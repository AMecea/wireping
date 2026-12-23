package config

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"regexp/syntax"
)

const (
	simplePattern = 100 // takes at most a moment, even for the longest response
	hardPattern   = 500 // the hardest that the dashboard accepts
)

// Regexp is a pattern, with an idea of how much work it makes.
type Regexp struct {
	*regexp.Regexp
	weight int
}

func (r *Regexp) UnmarshalText(b []byte) (err error) {
	if r.weight, err = weigh(string(b)); err == nil {
		r.Regexp, err = regexp.Compile(string(b))
	}
	return err
}

// MatchWithin is like Match, but gives up when ctx ends. A hard pattern can take
// minutes for a long response, and nothing else would stop that.
func (r *Regexp) MatchWithin(ctx context.Context, b []byte) (bool, error) {
	if r.weight <= simplePattern {
		return r.Match(b), nil
	}
	found := r.MatchReader(&stoppable{Reader: bytes.NewReader(b), ctx: ctx})
	return found, ctx.Err()
}

type stoppable struct {
	*bytes.Reader
	ctx  context.Context
	read int
}

func (s *stoppable) ReadRune() (rune, int, error) {
	if s.read++; s.read%256 == 0 && s.ctx.Err() != nil {
		return 0, 0, io.EOF
	}
	return s.Reader.ReadRune()
}

// weigh estimates the steps for each character and the memory of a pattern.
func weigh(pattern string) (int, error) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return 0, err
	}
	var size func(*syntax.Regexp) int
	size = func(re *syntax.Regexp) int {
		n := 1 + len(re.Rune)
		if re.Op == syntax.OpCharClass { // one step, but it can be a long list
			n = 1 + len(re.Rune)/200
		}
		for _, sub := range re.Sub {
			n += size(sub)
		}
		if re.Op == syntax.OpRepeat {
			n *= max(re.Min, re.Max, 1)
		}
		return n
	}
	return size(re), nil
}

// easy checks a pattern that somebody typed into the dashboard, before it is used.
func easy(pattern string) error {
	n, err := weigh(pattern)
	if err != nil {
		return errors.New("the pattern for the response is not a valid regular expression")
	} else if n > hardPattern {
		return errors.New("the pattern for the response is too long, or repeats too much: it would slow down all checks")
	}
	return nil
}
