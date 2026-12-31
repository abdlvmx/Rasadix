package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"rasadix/internal/auth"
)

const sealedPrefix = "rasadix:v1:"

// Bind every protected value to its setting so swapping fields fails closed.
func (c *Config) secrets(encrypt bool) error { return c.secretsAt(DataDir(), encrypt) }
func (c *Config) secretsAt(dir string, encrypt bool) error {
	for name, p := range map[string]*string{"telegram_token": &c.TelegramToken, "notification_webhook_url": &c.WebhookURL, "smtp_pass": &c.SMTPPass, "directory.password": &c.Directory.Password} {
		if *p == "" || (!encrypt && !strings.HasPrefix(*p, sealedPrefix)) {
			continue
		}
		box, err := auth.ConnectorCipher(filepath.Join(dir, "config-secrets.key"), encrypt)
		if err != nil {
			return errors.New("проверьте config-secrets.key")
		}
		if encrypt {
			b := box.Seal(nil, nil, []byte(*p), []byte(name))
			*p = sealedPrefix + base64.RawStdEncoding.EncodeToString(b)
		} else {
			b, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(*p, sealedPrefix))
			if err != nil {
				return errors.New("повреждены секреты интеграций")
			}
			v, err := box.Open(nil, nil, b, []byte(name))
			if err != nil {
				return errors.New("не удалось открыть секреты интеграций")
			}
			*p = string(v)
		}
	}
	return nil
}

const ConnectorHeader = "Rasadix connectors v1\n"

// ReadConnectorData also validates offline backups without using the live server key.
func ReadConnectorData(dir string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, "siem-connectors.json"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if body, sealed := bytes.CutPrefix(data, []byte(ConnectorHeader)); sealed {
		box, err := auth.ConnectorCipher(filepath.Join(dir, "siem-connectors.key"), false)
		if err != nil {
			return nil, err
		}
		data, err = box.Open(nil, nil, body, []byte(ConnectorHeader))
		if err != nil {
			return nil, errors.New("проверьте ключ siem-connectors.key")
		}
	}
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || !json.Valid(data) {
		return nil, errors.New("повреждены настройки интеграций")
	}
	return data, nil
}
