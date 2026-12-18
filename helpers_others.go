//go:build !darwin

package main

import "os"

func uiNotifyFile() (*os.File, error) { return os.Stderr, nil }
