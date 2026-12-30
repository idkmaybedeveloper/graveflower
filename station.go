package main

import (
	"os"
	"regexp"
	"strings"
)

type StationValues struct {
	SocketPath string
	DeviceID   string
	Platform   string
	Version    string // full firmware version like 0.369.1.50.4794659041.20261021.299
	Locale     string // normalized, e.g. ru-RU
	ChipID     string // /sys/class/aml_info/chipid
}

const (
	defaultCfgPath      = "/system/vendor/quasar/quasar.cfg"
	defaultVersionPath  = "/system/vendor/quasar/version_full"
	defaultSocketPath   = "/dev/keymaster_svc"
	defaultDeviceIDPath = "/sys/class/unifykeys/name"
	defaultDeviceIDRead = "/sys/class/unifykeys/read"
	defaultChipIDPath   = "/sys/class/aml_info/chipid"
)

// localeMap mirrors YandexIO::Device::locale() conversion table.
var localeMap = map[string]string{
	"RU.RU": "ru-RU",
	"AR.SA": "ar-SA",
	"EN.US": "en-US",
	"KK.KZ": "kk-KZ",
	"TR.TR": "tr-TR",
	"AR.EG": "ar-EG",
	"UZ.UZ": "uz-UZ",
	"AR.AE": "ar-AE",
}

func readFileTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func unifyKey(name string) string {
	if err := os.WriteFile(defaultDeviceIDPath, []byte(name), 0644); err != nil {
		return ""
	}
	return strings.TrimSpace(readFileTrim(defaultDeviceIDRead))
}

var (
	cfgDeviceTypeRe = regexp.MustCompile(`"deviceType"\s*:\s*"([^"]+)"`)
	cfgSocketRe     = regexp.MustCompile(`"keymasterProxySocketPath"\s*:\s*"([^"]+)"`)
	cmdlineValRe    = regexp.MustCompile(`androidboot\.(\w+)=([^\s]+)`)
)

func cmdlineValue(key string) string {
	b, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return ""
	}
	for _, m := range cmdlineValRe.FindAllStringSubmatch(string(b), -1) {
		if m[1] == key {
			return m[2]
		}
	}
	return ""
}

func GatherStationValues() StationValues {
	v := StationValues{}

	v.SocketPath = defaultSocketPath
	if m := cfgSocketRe.FindStringSubmatch(readFileTrim(defaultCfgPath)); m != nil && m[1] != "" {
		v.SocketPath = m[1]
	}

	v.DeviceID = unifyKey("deviceid")
	if v.DeviceID == "" {
		v.DeviceID = cmdlineValue("deviceid")
	}
	if v.DeviceID == "" {
		v.DeviceID = cmdlineValue("serialno")
	}

	if m := cfgDeviceTypeRe.FindStringSubmatch(readFileTrim(defaultCfgPath)); m != nil {
		v.Platform = m[1]
	}
	if v.Platform == "" {
		v.Platform = cmdlineValue("hardware")
	}

	v.Version = readFileTrim(defaultVersionPath)
	v.ChipID = readFileTrim(defaultChipIDPath)

	loc := cmdlineValue("localization")
	if loc == "" {
		loc = unifyKey("localization")
	}
	v.Locale = localeMap[loc]
	if v.Locale == "" {
		v.Locale = loc
	}

	return v
}
