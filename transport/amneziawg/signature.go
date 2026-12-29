package amneziawg

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// signature is one of the packets I1-I5: a row of parts, each of which writes
// its bytes anew for every packet.
type signature struct {
	parts []signaturePart
	size  int
}

type signaturePart struct {
	kind byte
	size int
	data []byte
}

const (
	partBytes     = 'b' // <b 0x…>: these bytes
	partRandom    = 'r' // <r n>: n random bytes
	partLetters   = 'l' // <rc n>: n random letters
	partDigits    = 'd' // <rd n>: n random digits
	partTimestamp = 't' // <t>: the time, four bytes
	partCounter   = 'c' // <c>: how many of these packets were sent, eight bytes
	partZero      = 'z' // <dz n>: n bytes of zero (the length of no data)
)

const (
	letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits  = "0123456789"
)

// ParseSignature reads a signature packet as AmneziaWG writes it, a row of
// tags: <b 0x…> for given bytes, <r n> / <rc n> / <rd n> for n random bytes /
// letters / digits, <t> for the time and <c> for a counter. Like AmneziaWG's
// own reader it passes over what is between the tags and over a tag's further
// values, and it takes the tags that stand for data (<d>, <ds>: nothing in a
// packet without data; <dz n>: n bytes of zero) and those of AmneziaWG 1.5
// for waiting (<wt …>, <wr …>: nothing). An unknown tag, a tag without the
// value it needs, and a packet of more than 1280 bytes are errors. A text
// that makes no bytes is no packet (nil).
func ParseSignature(spec string) (*signature, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	packet := &signature{}
	rest := spec
	for {
		start := strings.IndexByte(rest, '<')
		if start < 0 {
			break
		}
		end := strings.IndexByte(rest[start:], '>')
		if end < 0 {
			return nil, E.New("a tag is not closed")
		}
		fields := strings.Fields(rest[start+1 : start+end])
		rest = rest[start+end+1:]
		if len(fields) == 0 {
			return nil, E.New("empty tag")
		}
		var argument string
		if len(fields) > 1 {
			argument = fields[1]
		}
		var part signaturePart
		switch fields[0] {
		case "b":
			argument = strings.TrimPrefix(strings.TrimPrefix(argument, "0x"), "0X")
			data, err := hex.DecodeString(argument)
			if err != nil || len(data) == 0 {
				return nil, E.New("<b> wants bytes written in hexadecimal")
			}
			part = signaturePart{kind: partBytes, size: len(data), data: data}
		case "r", "rc", "rd", "dz":
			size, err := strconv.Atoi(argument)
			if err != nil || size < 0 {
				return nil, E.New("<", fields[0], "> wants a length")
			}
			if size == 0 {
				continue
			}
			part = signaturePart{kind: partRandom, size: size}
			switch fields[0] {
			case "rc":
				part.kind = partLetters
			case "rd":
				part.kind = partDigits
			case "dz":
				part.kind = partZero
			}
		case "t":
			part = signaturePart{kind: partTimestamp, size: 4}
		case "c":
			part = signaturePart{kind: partCounter, size: 8}
		case "d", "ds", "wt", "wr":
			continue
		default:
			return nil, E.New("unknown tag <", fields[0], ">")
		}
		// (compared this way round: a sum could pass every number there is)
		if part.size > maxPrefacePacket-packet.size {
			return nil, E.New("longer than ", maxPrefacePacket, " bytes")
		}
		packet.size += part.size
		packet.parts = append(packet.parts, part)
	}
	if len(packet.parts) == 0 {
		return nil, nil
	}
	return packet, nil
}

// write fills destination (of p.size bytes) with a new packet.
func (p *signature) write(destination []byte, counter *atomic.Uint64) {
	for _, part := range p.parts {
		field := destination[:part.size]
		destination = destination[part.size:]
		switch part.kind {
		case partBytes:
			copy(field, part.data)
		case partRandom:
			rand.Read(field)
		case partLetters:
			rand.Read(field)
			for i, value := range field {
				field[i] = letters[int(value)%len(letters)]
			}
		case partDigits:
			rand.Read(field)
			for i, value := range field {
				field[i] = digits[int(value)%len(digits)]
			}
		case partTimestamp:
			binary.BigEndian.PutUint32(field, uint32(time.Now().Unix()))
		case partCounter:
			binary.BigEndian.PutUint64(field, counter.Load())
		case partZero:
			clear(field)
		}
	}
}
