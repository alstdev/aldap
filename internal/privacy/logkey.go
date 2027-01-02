package privacy

import "strings"

// SplitLogKey cuts the record key of the log after the account key.
func SplitLogKey(key string) (account, after string) {
	i := strings.IndexByte(key, 0)
	if i <= 0 {
		return "", key
	}
	return key[:i], key[i:]
}
