//go:build windows

package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	identityFileMagic       = "FHID"
	identityFileVersion     = byte(1)
	cryptProtectUIForbidden = 0x1
	maxIdentityFileSize     = 1 << 20
)

type dataBlob struct {
	size uint32
	data *byte
}

var (
	crypt32  = syscall.NewLazyDLL("crypt32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	cryptProtectData   = crypt32.NewProc("CryptProtectData")
	cryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	localFree          = kernel32.NewProc("LocalFree")
)

func protectWithDPAPI(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return nil, errors.New("empty identity data")
	}

	in := dataBlob{
		size: uint32(len(input)),
		data: &input[0],
	}
	var out dataBlob

	result, _, callErr := cryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)

	runtime.KeepAlive(input)

	if result == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", callErr)
	}

	if out.data == nil {
		return nil, errors.New("DPAPI returned a nil output")
	}
	defer localFree.Call(uintptr(unsafe.Pointer(out.data)))

	if out.size == 0 || out.size > maxIdentityFileSize {
		return nil, errors.New("invalid DPAPI protected output size")
	}

	native := unsafe.Slice(out.data, int(out.size))
	return append([]byte(nil), native...), nil
}

func unprotectWithDPAPI(input []byte) ([]byte, error) {
	if len(input) == 0 || len(input) > maxIdentityFileSize {
		return nil, errors.New("invalid protected identity data size")
	}

	in := dataBlob{
		size: uint32(len(input)),
		data: &input[0],
	}
	var out dataBlob

	result, _, callErr := cryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)

	runtime.KeepAlive(input)

	if result == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", callErr)
	}

	if out.data == nil {
		return nil, errors.New("DPAPI returned a nil output")
	}
	defer localFree.Call(uintptr(unsafe.Pointer(out.data)))

	if out.size != ed25519.PrivateKeySize {
		return nil, errors.New("invalid DPAPI decrypted output size")
	}

	native := unsafe.Slice(out.data, int(out.size))
	resultBytes := append([]byte(nil), native...)
	clear(native)

	return resultBytes, nil
}

// SaveIdentity stores an Ed25519 identity protected by Windows DPAPI.
// It refuses to overwrite an existing file.
func SaveIdentity(path string, id *Identity) error {
	if id == nil || len(id.privateKey) != ed25519.PrivateKeySize {
		return errors.New("identity is not initialized")
	}

	derived := ed25519.NewKeyFromSeed(
		id.privateKey[:ed25519.SeedSize],
	)
	defer clear(derived)

	if !bytes.Equal(derived, id.privateKey) {
		return errors.New("identity private key is inconsistent")
	}

	expectedPublic := derived.Public().(ed25519.PublicKey)

	if !bytes.Equal(expectedPublic, id.publicKey) {
		return errors.New("identity public key mismatch")
	}

	expectedNodeID, err := NodeIDFromPublicKey(expectedPublic)
	if err != nil {
		return err
	}

	if id.nodeID != expectedNodeID {
		return errors.New("identity NodeID mismatch")
	}

	protected, err := protectWithDPAPI(id.privateKey)
	if err != nil {
		return err
	}
	defer clear(protected)

	fileData := make([]byte, 0, len(identityFileMagic)+1+len(protected))
	fileData = append(fileData, identityFileMagic...)
	fileData = append(fileData, identityFileVersion)
	fileData = append(fileData, protected...)
	defer clear(fileData)

	if len(fileData) > maxIdentityFileSize {
		return errors.New("identity file exceeds maximum size")
	}

	file, err := os.OpenFile(
		path,
		os.O_WRONLY|os.O_CREATE|os.O_EXCL,
		0600,
	)
	if err != nil {
		return fmt.Errorf("cannot create identity file: %w", err)
	}

	ok := false
	defer func() {
		if !ok {
			_ = file.Close()
			_ = os.Remove(path)
		}
	}()

	n, err := file.Write(fileData)
	if err != nil {
		return fmt.Errorf("cannot write identity file: %w", err)
	}
	if n != len(fileData) {
		return io.ErrShortWrite
	}

	if err := file.Sync(); err != nil {
		return fmt.Errorf("cannot sync identity file: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("cannot close identity file: %w", err)
	}

	ok = true
	return nil
}

// LoadIdentity restores and validates an identity protected by Windows DPAPI.
func LoadIdentity(path string) (*Identity, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open identity file: %w", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot inspect identity file: %w", err)
	}

	if !info.Mode().IsRegular() {
		return nil, errors.New("identity path is not a regular file")
	}

	headerSize := int64(len(identityFileMagic) + 1)
	if info.Size() <= headerSize || info.Size() > maxIdentityFileSize {
		return nil, errors.New("invalid identity file size")
	}

	fileData, err := io.ReadAll(
		io.LimitReader(file, maxIdentityFileSize+1),
	)
	if err != nil {
		return nil, fmt.Errorf("cannot read identity file: %w", err)
	}
	defer clear(fileData)

	if len(fileData) <= len(identityFileMagic)+1 ||
		len(fileData) > maxIdentityFileSize {
		return nil, errors.New("invalid identity file")
	}

	if string(fileData[:len(identityFileMagic)]) != identityFileMagic {
		return nil, errors.New("invalid identity file header")
	}

	if fileData[len(identityFileMagic)] != identityFileVersion {
		return nil, errors.New("unsupported identity file version")
	}

	privateBytes, err := unprotectWithDPAPI(
		fileData[len(identityFileMagic)+1:],
	)
	if err != nil {
		return nil, err
	}
	defer clear(privateBytes)

	if len(privateBytes) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}

	privateKey := append(
		ed25519.PrivateKey(nil),
		privateBytes...,
	)

	derived := ed25519.NewKeyFromSeed(
		privateKey[:ed25519.SeedSize],
	)
	defer clear(derived)

	if !bytes.Equal(derived, privateKey) {
		clear(privateKey)
		return nil, errors.New("inconsistent private key")
	}

	publicKey := append(
		ed25519.PublicKey(nil),
		derived[ed25519.SeedSize:]...,
	)

	nodeID, err := NodeIDFromPublicKey(publicKey)
	if err != nil {
		clear(privateKey)
		clear(publicKey)
		return nil, err
	}

	return &Identity{
		privateKey: privateKey,
		publicKey:  publicKey,
		nodeID:     nodeID,
	}, nil
}
