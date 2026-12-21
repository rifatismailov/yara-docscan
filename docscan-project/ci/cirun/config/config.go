// Package config — налаштування cirun з YAML (docscan-project/ci/config.yaml).
//
// У конфігу немає паролів: лише посилання на них (*_ref), які розгортає Resolver (secrets.go) —
// з бази KeePassXC, з ~/.docscan/hosts.json або зі змінної середовища. config.yaml не йде в git (.gitignore);
// у репозиторії лежить config.example.yaml.
package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// KeePassXC — де лежить база паролів і як її відкрити.
type KeePassXC struct {
	Database     string `yaml:"database"`      // файл .kdbx
	Unlock       string `yaml:"unlock"`        // keychain | prompt | key_file
	KeychainItem string `yaml:"keychain_item"` // ім'я запису в Связці ключів macOS (unlock: keychain)
	KeyFile      string `yaml:"key_file"`      // файл-ключ (unlock: key_file)
	CLI          string `yaml:"cli"`           // шлях до keepassxc-cli; порожньо — знайти самому
}

// Secrets — джерела секретів для посилань *_ref.
type Secrets struct {
	HostsFile string    `yaml:"hosts_file"` // старі посилання hosts:<профіль>[.<поле>]
	KeePassXC KeePassXC `yaml:"keepassxc"`  // посилання keepassxc:<група/запис>[#атрибут]
}

// Release — реліз програми на GitHub (cirun release; gh має бути встановлений і авторизований).
type Release struct {
	Repo string `yaml:"repo"` // "owner/repo"; порожньо — з адреси push.remote
	// SigningKeyRef — приватний ключ ed25519 (base64 seed), яким підписується manifest.json релізу; updater на ПК
	// приймає лише підписані релізи. За замовчуванням keepassxc:CI/Release/signing-key
	SigningKeyRef string `yaml:"signing_key_ref"`
}

// Push — git push коміту на GitHub.
type Push struct {
	Remote string `yaml:"remote"` // git remote GitHub (за замовчуванням docscan)
}

// Config — увесь конфіг.
type Config struct {
	Version int    `yaml:"version"`
	OutDir  string `yaml:"out_dir"` // куди складати активи релізів (ci-out)
	Repo    struct {
		Message string `yaml:"message"` // порожньо — "ci: <файли>"
	} `yaml:"repo"`
	Secrets Secrets `yaml:"secrets"`
	Push    Push    `yaml:"push"`
	Release Release `yaml:"release"`

	Path string `yaml:"-"` // звідки завантажено
}

// Load читає YAML і підставляє значення за замовчуванням. Невідомі поля — помилка
// (одруківка в назві поля інакше мовчки вимкнула б налаштування).
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{Path: path}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.defaults()
	return c, nil
}

func (c *Config) defaults() {
	if c.OutDir == "" {
		c.OutDir = "ci-out"
	}
	if c.Secrets.HostsFile == "" {
		c.Secrets.HostsFile = "~/.docscan/hosts.json"
	}
	if c.Secrets.KeePassXC.Unlock == "" {
		c.Secrets.KeePassXC.Unlock = "keychain"
	}
	if c.Secrets.KeePassXC.KeychainItem == "" {
		c.Secrets.KeePassXC.KeychainItem = "docscan-kdbx"
	}
	if c.Release.SigningKeyRef == "" {
		c.Release.SigningKeyRef = "keepassxc:CI/Release/signing-key"
	}
	if c.Push.Remote == "" {
		c.Push.Remote = "docscan"
	}
}

// ExpandHome розгортає «~/…» у повний шлях від домашньої теки.
func ExpandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		h, _ := os.UserHomeDir()
		return filepath.Join(h, p[2:])
	}
	return p
}
