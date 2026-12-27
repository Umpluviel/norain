//go:build norain_setup && (windows || linux)

package main

import (
	"crypto/sha256"
	"fmt"
)

// Only exact archived builds are eligible for an in-place update. Never
// trust an old manifest alone to authorize replacement of local files.
const upgradeFrom = "3.0.0-dev.5"
const firstPreview = "3.0.0-dev.1"

func upgradeFiles(tag string) map[string]priorFile {
	switch tag {
	case upgradeFrom:
		return priorRelease
	case "3.0.0-dev.4":
		return fourthRelease
	case "3.0.0-dev.3":
		return thirdRelease
	case "3.0.0-dev.2":
		return secondRelease
	case firstPreview:
		return initialRelease
	}
	return nil
}

type priorFile struct {
	digest string
	size   int64
}

func (p priorFile) matches(data []byte) bool {
	return p.size == int64(len(data)) && p.digest == fmt.Sprintf("%x", sha256.Sum256(data))
}

var initialRelease = map[string]priorFile{
	"licenses/Go.txt":             {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/go-toml.txt":        {"26844e4b53c5adec04e557fd7dfef281cc0205a7d355626b1c68b778b99e9e7b", 1101},
	"licenses/norain-0.2.6.txt":   {"7ea5bfb256ad40d630198c4dd8d5a55ce1c3da96e0cd27e150c13d911bb5db48", 1091},
	"licenses/quic-go.txt":        {"77d0b7b53e8abb84cf4dd3f9945a7fdf27044240d2e8023966a721a9a46fe96e", 1091},
	"licenses/vendor-notices.txt": {"a0cf37e7656a1ed2f037a32e96dc6571949d35cfd0e832aa2f59301b6a38a55a", 50952},
	"licenses/x-crypto.txt":       {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-net.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-sys.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"norain":                      {"b55b204270f9d4c16ddafd95a558cd61658cabfb83a19027854fb5bb1554693b", 24008106},
	"norain-desktop.exe":          {"af8be72e5b6819a16dd172b4f9235518e0735e1e280ef9bb0d0fab389f5fe355", 17133568},
	"norain-server":               {"0523eee619aa2ee53c87517ca1bcf7ae53788e3a296a07bcecd2aa5e55f81f26", 24008322},
	"norain-server.exe":           {"9fc0f470c577deebfb4e1c5f71dd9257133da1f6d25039694d440620da54cd2b", 24217600},
	"norain-settings.exe":         {"fbf7d2a47aa162691b1ef40f98266dd9313b27638b881afa3e9ef4b7b6c025f3", 5297152},
	"norain.exe":                  {"ff42c6c564c179f3905babccddbc4d3c752ff3486af8883a6b436bc8c6681813", 24217088},
	"norains":                     {"3b668b4d1b59b7c28b85dd1c3cc83ae554f3342897c879916be498fcd0d0f735", 24027724},
	"norains.exe":                 {"b1c32a884e74b423d9a0413bff1a00f1cf958dfaff23935d2a14eeb3912fd9a7", 24246784},
}

var secondRelease = map[string]priorFile{
	"licenses/Go.txt":             {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/go-toml.txt":        {"26844e4b53c5adec04e557fd7dfef281cc0205a7d355626b1c68b778b99e9e7b", 1101},
	"licenses/norain-0.2.6.txt":   {"7ea5bfb256ad40d630198c4dd8d5a55ce1c3da96e0cd27e150c13d911bb5db48", 1091},
	"licenses/quic-go.txt":        {"77d0b7b53e8abb84cf4dd3f9945a7fdf27044240d2e8023966a721a9a46fe96e", 1091},
	"licenses/vendor-notices.txt": {"a0cf37e7656a1ed2f037a32e96dc6571949d35cfd0e832aa2f59301b6a38a55a", 50952},
	"licenses/x-crypto.txt":       {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-net.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-sys.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"norain":                      {"38ef46bf34ccff30d9d87fe27ad5590700af697438d24a109fd8abd614749e20", 24075606},
	"norain-desktop":              {"bf8cd71856333ec9be2a4aba97eabe723a574eae01944e4791e9c001a27298d2", 16760992},
	"norain-desktop.exe":          {"0d9ad9924448fbf7815e2a2bd2fafca1750b331529d37f81057396958618a3c9", 17205760},
	"norain-server":               {"7785fa9f2d84153a23405fe8e964d95db7b3ac8a9cbda81d2b987fa222b6dd26", 24075758},
	"norain-server.exe":           {"c0ca21ae2541b50ab3f49f0f7df6fae4b9b606fda708f8eac32549fb7cbcec0f", 24278528},
	"norain-settings.exe":         {"3f96d77d912f4112031e8b934934914ee2cb0efc3fac233c509963c7ae33c206", 5297664},
	"norain.exe":                  {"2b1b98b3754c17329f964f190ed574f1a9cff804777ca259df5f3d0e46ff13ea", 24278528},
	"norains":                     {"76d71b5a1d41dcd03bee5556d9d6df6448b84edb717c527517813cc58a63c028", 24095608},
	"norains.exe":                 {"1c819d5a7fff8c5ef38b6de285bbc8d0ebc791a66f367dc3be0de32ebd8157f9", 24309760},
}

var thirdRelease = map[string]priorFile{
	"licenses/Go.txt":             {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/go-toml.txt":        {"26844e4b53c5adec04e557fd7dfef281cc0205a7d355626b1c68b778b99e9e7b", 1101},
	"licenses/norain-0.2.6.txt":   {"7ea5bfb256ad40d630198c4dd8d5a55ce1c3da96e0cd27e150c13d911bb5db48", 1091},
	"licenses/quic-go.txt":        {"77d0b7b53e8abb84cf4dd3f9945a7fdf27044240d2e8023966a721a9a46fe96e", 1091},
	"licenses/vendor-notices.txt": {"a0cf37e7656a1ed2f037a32e96dc6571949d35cfd0e832aa2f59301b6a38a55a", 50952},
	"licenses/x-crypto.txt":       {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-net.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-sys.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"norain":                      {"cc92bc0824691943f9fa7156ca370cebbaf91bb3ae024b9ed9cf986d9e8f005f", 24079178},
	"norain-desktop":              {"9a7a4cedc48de0148b37a553c91b1dbd135cd7dbccf9bee7366ebdbd853d015a", 16765088},
	"norain-desktop.exe":          {"b96e1ce97d836d6b0d20b022ddd5abadea6e782cc987d487f8764208baf6223f", 17234944},
	"norain-server":               {"ef7b63efaf7db8876fc5f3f46cb933568b9d9dcd9afba39283db12d06c0175e8", 24079098},
	"norain-server.exe":           {"3e517ff377ebf2e3c3aa13f39ab1837d04b844e3a1639f13609e4df67c63fb3e", 24316928},
	"norain-settings.exe":         {"88d80b475be206920f1dde9937d1abf14139aadf30383929f19521c60de07910", 5297664},
	"norain.exe":                  {"438bd7de0cbc309de5057bdf764345d5820446b63b80dfc0880164ecdcf24f35", 24317440},
	"norains":                     {"c7daabf16e5c88bdb9f1c90aaf911a1263062100066166cd4321d60e448252ed", 24103700},
	"norains.exe":                 {"5c9aaec44f7d883bcd7da5d92c4d13e5efdccb88ccbac94070328f60dba372ed", 24349696},
}

var fourthRelease = map[string]priorFile{
	"licenses/Go.txt":             {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/go-toml.txt":        {"26844e4b53c5adec04e557fd7dfef281cc0205a7d355626b1c68b778b99e9e7b", 1101},
	"licenses/norain-0.2.6.txt":   {"7ea5bfb256ad40d630198c4dd8d5a55ce1c3da96e0cd27e150c13d911bb5db48", 1091},
	"licenses/quic-go.txt":        {"77d0b7b53e8abb84cf4dd3f9945a7fdf27044240d2e8023966a721a9a46fe96e", 1091},
	"licenses/vendor-notices.txt": {"a0cf37e7656a1ed2f037a32e96dc6571949d35cfd0e832aa2f59301b6a38a55a", 50952},
	"licenses/x-crypto.txt":       {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-net.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-sys.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"norain":                      {"7fccda849e5f8edfff3f86067cc0df0b40cac037b9a2aaea03e042584c79c5a6", 24186771},
	"norain-desktop":              {"58b081195812c613f9f8ceeb984edfc81b69fde678289733dc09b733a40e97c2", 16859296},
	"norain-desktop.exe":          {"6e5e0a4fb58f9c93e879227c73637dac3153e1cdb5376c4590e0c85705321012", 17338880},
	"norain-server":               {"a38603cbff0d0e938997bf02470f669e45c2e7e7ea6f2ebe46c6447337265f71", 24187075},
	"norain-server.exe":           {"13a70c77f7f3b8b487ab83f34d841d3c0a4ab7cc14a20cb5d8ed440842ed719e", 24416256},
	"norain-settings.exe":         {"dcedd975c79d66a4a926108429568663e00c9c5476db67469e4f52d317a5571a", 5298176},
	"norain.exe":                  {"226ccb15070f14f03c4788207c0f397e19cd6d2783bd2cc126a9bf054431ad74", 24416768},
	"norains":                     {"ed7c3a3369830ab53f307f57ab79a0a8c443f382775cb408d8c3c9631856cd7e", 24207965},
	"norains.exe":                 {"f148caa5b38e5f218e7b7d87cc002c0421c3aa72cd25cdecf15c97487eb04b3e", 24454144},
}

var priorRelease = map[string]priorFile{
	"licenses/Go.txt":             {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/go-toml.txt":        {"26844e4b53c5adec04e557fd7dfef281cc0205a7d355626b1c68b778b99e9e7b", 1101},
	"licenses/norain-0.2.6.txt":   {"7ea5bfb256ad40d630198c4dd8d5a55ce1c3da96e0cd27e150c13d911bb5db48", 1091},
	"licenses/quic-go.txt":        {"77d0b7b53e8abb84cf4dd3f9945a7fdf27044240d2e8023966a721a9a46fe96e", 1091},
	"licenses/vendor-notices.txt": {"a0cf37e7656a1ed2f037a32e96dc6571949d35cfd0e832aa2f59301b6a38a55a", 50952},
	"licenses/x-crypto.txt":       {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-net.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"licenses/x-sys.txt":          {"911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad", 1453},
	"norain":                      {"17fc0012068c4349029afd3831fe7c7e64e76590dfd2cf017a29d3569b34c12e", 24255226},
	"norain-desktop":              {"f6600ccbd0ce3e4ba0c1c90ab4b30c1b1d01104770ee1a7cb28de955a57a915c", 16933024},
	"norain-desktop.exe":          {"5ab2e377f592bf0f968194af0d23a44dbdd64dcf96d4e590132452d68f77bb6e", 17431552},
	"norain-server":               {"6624d6b79ddb5a4ae3b4ee8eab4c125e94989d77d0e9e21eb48b1272dc6d3235", 24255498},
	"norain-server.exe":           {"dcaee5ff5b6a6539ecf4de1a88314e4f003b75ad5a9dc6907102fb0eeb5a1109", 24489984},
	"norain-settings.exe":         {"8ee5bad1ceb1f1ac4d7a3839689820bf8d3c8e17628a3f34fc4ac7b30ffaaba5", 5298176},
	"norain.exe":                  {"5b358de04707676b776fc81f58dc5679e7843667986b80ac98006a4bbb6c05df", 24489984},
	"norains":                     {"ba753c0ccdd81997971878ffcd4d139d70cfd18989b07d85fe6d2e4c4beb1490", 24279364},
	"norains.exe":                 {"239d60074e32334519d07ffe6c525f3f7284d49bfbe4dce075fa8f2421f41ede", 24525824},
}
