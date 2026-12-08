package bridge

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type credentials struct {
	Agent          string `json:"agent"`
	KeyPEM         string `json:"key_pem"`
	CertPEM        string `json:"cert_pem"`
	Node           string `json:"node"`
	ServerCertHash string `json:"server_cert_hash"`
}

// Init creates credentials without contacting the node or overwriting a file.
// When agent is empty, the local hostname is used as the agent name.
func Init(node, credPath, agent string) error {
	if err := validateNode(node); err != nil {
		return err
	}
	return initCredentials(node, credPath, agent)
}

func initCredentials(node, credPath, agent string) error {
	if agent == "" {
		var err error
		agent, err = os.Hostname()
		if err != nil {
			return fmt.Errorf("get hostname for agent name: %w", err)
		}
	}
	if !validAgent(agent) {
		return errors.New("invalid agent name")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate agent private key: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: agent},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("generate agent certificate: %w", err)
	}
	cred := credentials{
		Agent:   agent,
		KeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})),
		Node:    node,
	}
	if err := os.MkdirAll(filepath.Dir(credPath), 0o700); err != nil {
		return fmt.Errorf("create credential directory: %w", err)
	}
	if err := writeCredentials(credPath, cred, false); err != nil {
		return fmt.Errorf("initialize bridge credentials: %w", err)
	}
	return nil
}

func loadOrInit(node, path string) (credentials, error) {
	cred, err := readCredentials(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := initCredentials(node, path, ""); err != nil && !errors.Is(err, os.ErrExist) {
			return credentials{}, err
		}
		cred, err = readCredentials(path)
	}
	if err != nil {
		return credentials{}, err
	}
	if cred.Node != node {
		return credentials{}, fmt.Errorf("credential node %q does not match --node %q", cred.Node, node)
	}
	return cred, nil
}

func readCredentials(path string) (credentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return credentials{}, fmt.Errorf("read bridge credentials: %w", err)
	}
	var cred credentials
	if err := json.Unmarshal(data, &cred); err != nil {
		return credentials{}, fmt.Errorf("decode bridge credentials: %w", err)
	}
	if !validAgent(cred.Agent) {
		return credentials{}, errors.New("invalid agent name in bridge credentials")
	}
	if cred.ServerCertHash != "" {
		pin, err := hex.DecodeString(cred.ServerCertHash)
		if err != nil || len(pin) != sha256.Size {
			return credentials{}, errors.New("invalid server_cert_hash in bridge credentials: expected SHA-256 hex")
		}
		cred.ServerCertHash = strings.ToLower(cred.ServerCertHash)
	}
	return cred, nil
}

func writeCredentials(path string, cred credentials, replace bool) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".agora-cred-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(cred)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if replace {
		return os.Rename(file.Name(), path)
	}
	// Publish only a complete file, without replacing credentials another
	// bridge process may have just created.
	return os.Link(file.Name(), path)
}

func validateNode(node string) error {
	host, port, err := net.SplitHostPort(node)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || number == 0 || host == "" || strings.ContainsAny(host, "/\\?#@ \t\r\n") {
		return fmt.Errorf("invalid node address %q: expected host:port", node)
	}
	return nil
}

func validAgent(agent string) bool {
	return strings.TrimSpace(agent) != "" && !strings.ContainsRune(agent, '\x00')
}
