package main

func registerNativeFlags() func(string, string, bool, bool) (bool, error) {
	return func(string, string, bool, bool) (bool, error) { return false, nil }
}

func setInstalledDataDir() {}
