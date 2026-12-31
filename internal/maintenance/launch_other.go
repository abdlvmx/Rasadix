//go:build !linux && !darwin

package maintenance

import "errors"

func launch() error {
	return errors.New("обновите сервер штатным установщиком")
}
