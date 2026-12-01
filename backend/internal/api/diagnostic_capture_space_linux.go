package api

import "golang.org/x/sys/unix"

const captureReserveLimit = 256 << 20

// captureSpaceLow: захват оставляет базе и журналам 5% раздела, но не больше
// captureReserveLimit.
func captureSpaceLow(path string) bool {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil || stat.Bsize <= 0 {
		return false
	}
	block := uint64(stat.Bsize)
	return stat.Bavail*block < min(stat.Blocks*block/20, captureReserveLimit)
}
