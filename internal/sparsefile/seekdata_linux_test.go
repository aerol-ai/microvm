package sparsefile

// seekDataRefusedPath refuses SEEK_DATA (EINVAL: /proc's seq files take
// only SEEK_SET and SEEK_CUR) and reads to its end in a few KiB. Not
// /dev/null: Linux answers every lseek on it with 0, SEEK_HOLE included,
// so DataRanges never moved past offset 0 before #1884's guard. It appended empty ranges until
// the go-tests (rest) CI runner ran out of memory and was shut down.
const seekDataRefusedPath = "/proc/self/status"
