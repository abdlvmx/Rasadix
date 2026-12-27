package main

import "rasadix/internal/winsvc"

func nativeService(string) error      { return winsvc.ErrUnsupported }
func verifyNativeServer(string) error { return winsvc.ErrUnsupported }

func setInstalledDataDir() {}
