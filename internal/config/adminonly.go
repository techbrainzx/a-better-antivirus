package config

func AdminOnly(path string) error { return restrictSecrets(path) }
