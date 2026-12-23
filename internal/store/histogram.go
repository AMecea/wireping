package store

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"time"
)

// Histogram counts response times in buckets that grow by 10%, so hourly
// summaries can be added together and still give percentiles within about 5%.
type Histogram [120]uint32

const growth = 1.1

func bucket(d time.Duration) int {
	ms := float64(d) / float64(time.Millisecond)
	if ms <= 1 {
		return 0
	}
	return min(int(math.Log(ms)/math.Log(growth))+1, len(Histogram{})-1)
}

func (h *Histogram) Add(d time.Duration) { h[bucket(d)]++ }

func (h *Histogram) Merge(o *Histogram) {
	for i, n := range o {
		h[i] += n
	}
}

// Percentile returns the time below which the given share (0 to 1) is. Inside a
// bucket it takes the times as evenly spread.
func (h *Histogram) Percentile(p float64) time.Duration {
	var total uint64
	for _, n := range h {
		total += uint64(n)
	}
	if total == 0 {
		return 0
	}
	rank := max(uint64(math.Ceil(p*float64(total))), 1)
	for i, n := range h {
		if rank <= uint64(n) {
			if i == 0 {
				return time.Millisecond / 2
			}
			part := (float64(rank) - 0.5) / float64(n)
			return time.Duration(math.Pow(growth, float64(i)-1+part) * float64(time.Millisecond))
		}
		rank -= uint64(n)
	}
	return 0
}

// encode stores the first used bucket, then the counts up to the last used one.
func (h *Histogram) encode() []byte {
	first, last := 0, len(h)-1
	for first < last && h[first] == 0 {
		first++
	}
	for last > first && h[last] == 0 {
		last--
	}
	b := []byte{byte(first)}
	for _, n := range h[first : last+1] {
		b = binary.AppendUvarint(b, uint64(n))
	}
	return b
}

func decode(b []byte) (h Histogram) {
	if len(b) == 0 {
		return h
	}
	i := int(b[0])
	for b = b[1:]; len(b) > 0 && i < len(h); i++ {
		n, size := binary.Uvarint(b)
		if size <= 0 {
			break
		}
		h[i], b = uint32(n), b[size:]
	}
	return h
}

// Other nodes get the short form too.
func (h Histogram) MarshalJSON() ([]byte, error) { return json.Marshal(h.encode()) }

func (h *Histogram) UnmarshalJSON(b []byte) error {
	var short []byte
	err := json.Unmarshal(b, &short)
	*h = decode(short)
	return err
}
