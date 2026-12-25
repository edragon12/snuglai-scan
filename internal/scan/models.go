package scan

// v0.2.8: local GGUF model files. A GGUF file holds a header, a metadata table (which includes the
// chat template), a tensor table, alignment padding and the weights. Model runtimes such as
// llama.cpp read each tensor at the position the tensor table gives and never look at bytes after
// the last tensor, so data can be hidden there. The chat template is a small Jinja program that is
// applied before every reply and can carry hidden instructions or template-injection code.
//
// The threat patterns checked here follow the public GGUF Radar project by @Root0ne
// (https://github.com/Root0ne/gguf-radar; code MIT, rules and docs CC BY 4.0). This is an
// independent pure-Go reimplementation: nothing from GGUF Radar is copied or executed, models are
// never loaded or run, and model files are only opened for reading.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"snuglai-scan/internal/model"
)

const (
	maxGGUFFiles       = 3000      // model files inspected in one scan
	maxGGUFEntries     = 400000    // directory entries visited while looking for model files
	maxGGUFDepth       = 8         // depth below a model folder
	maxGGUFKV          = 1 << 20   // metadata entries accepted
	maxGGUFTensors     = 4 << 20   // tensors accepted
	maxGGUFKeyLen      = 64 << 10  // one metadata key kept
	maxGGUFTemplate    = 4 << 20   // one chat template kept for inspection
	maxGGUFName        = 4 << 10   // general.name / general.architecture
	maxGGUFArrayItems  = 64 << 20  // array elements skipped
	maxGGUFArrayDepth  = 4         // nested arrays
	maxGGUFHeaderBytes = 1 << 30   // header + metadata + tensor table read before giving up
	ggufTrailSample    = 64 << 10  // trailing bytes sampled for signatures
	ggufTrailZeroScan  = 256 << 20 // trailing bytes checked for non-zero content at most
	ggufTrailPadSlack  = 64        // non-zero trailing data up to this size is reported as Low
	maxGGUFFindingsPer = 6         // findings reported per model file
)

var errGGUF = errors.New("malformed GGUF")

// ---- discovery -------------------------------------------------------------------------------

type ggufCandidate struct {
	path string
	blob bool // found by magic bytes (Ollama / Hugging Face blob without .gguf extension)
}

// ggufModelDirs lists the well-known local model folders.
func (s *Scanner) ggufModelDirs() []string {
	dirs := []string{
		s.home(".ollama", "models"),
		s.home(".lmstudio", "models"),
		s.home(".cache", "lm-studio", "models"),
		s.home(".cache", "huggingface", "hub"),
		s.home("Library", "Application Support", "Jan", "data", "models"),
		s.home("jan", "models"),
		s.home(".jan", "models"),
		s.home("Library", "Application Support", "nomic.ai", "GPT4All"),
		s.home(".local", "share", "nomic.ai", "GPT4All"),
		s.home("AppData", "Local", "nomic.ai", "GPT4All"),
		s.home("AppData", "Local", "Jan", "data", "models"),
		s.sys("usr/share/ollama/.ollama/models"),
		s.sys("var/lib/ollama/models"),
	}
	if v := s.cfg.Env("OLLAMA_MODELS"); v != "" && filepath.IsAbs(v) {
		dirs = append(dirs, filepath.Clean(v))
	}
	if v := s.cfg.Env("HF_HOME"); v != "" && filepath.IsAbs(v) {
		dirs = append(dirs, filepath.Join(v, "hub"))
	}
	return dirs
}

func isGGUFName(name string) bool { return strings.HasSuffix(strings.ToLower(name), ".gguf") }

// hasGGUFMagic reads the first 4 bytes of a file (read-only).
func hasGGUFMagic(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	var b [4]byte
	n, _ := io.ReadFull(f, b[:])
	return n == 4 && (string(b[:]) == "GGUF" || string(b[:]) == "FUGG")
}

// findGGUFFiles collects .gguf files and GGUF blobs without that extension from the model folders
// and the .gguf files the home walk met. Duplicates (same resolved path or same file) are dropped.
func (s *Scanner) findGGUFFiles() (out []ggufCandidate, capped bool) {
	seenPath := map[string]bool{}
	seenID := map[string]bool{}
	add := func(p string, blob bool) {
		if len(out) >= maxGGUFFiles {
			capped = true
			return
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		real := abs
		if r, err := filepath.EvalSymlinks(abs); err == nil {
			real = r
		}
		if seenPath[real] {
			return
		}
		st, err := os.Stat(real)
		if err != nil || !st.Mode().IsRegular() {
			return
		}
		if id, ok := fileIdentity(st); ok {
			if seenID[id] {
				return
			}
			seenID[id] = true
		}
		seenPath[real] = true
		out = append(out, ggufCandidate{path: p, blob: blob})
	}

	entries := 0
	for _, root := range s.ggufModelDirs() {
		if s.stopWalk() || capped {
			break
		}
		if s.homeBad && s.underHome(root) {
			continue
		}
		st, err := os.Lstat(root)
		if err != nil || !st.IsDir() {
			continue // missing, or a symlinked folder (not followed)
		}
		if s.isProtectedPath(root) || !s.guardDir(root) {
			continue
		}
		rootDepth := strings.Count(filepath.Clean(root), string(filepath.Separator))
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if s.stopWalk() || capped {
				return fs.SkipAll
			}
			entries++
			if entries > maxGGUFEntries {
				capped = true
				return fs.SkipAll
			}
			if err != nil {
				s.readable(err)
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if p != root {
					if strings.Count(p, string(filepath.Separator))-rootDepth >= maxGGUFDepth {
						return fs.SkipDir
					}
					if !s.guardDir(p) {
						return fs.SkipDir
					}
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil // symlinks are not followed
			}
			name := d.Name()
			parent := filepath.Base(filepath.Dir(p))
			switch {
			case isGGUFName(name):
				add(p, false)
			case parent == "blobs" && (strings.HasPrefix(name, "sha256-") || strings.HasPrefix(p, s.home(".cache", "huggingface"))):
				if hasGGUFMagic(p) {
					add(p, true)
				}
			}
			return nil
		})
	}
	for _, p := range s.walk.ggufFiles {
		if s.cancelled() {
			break
		}
		if !s.isProtectedPath(p) {
			add(p, false)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, capped
}

// openGuarded opens a file read-only, giving up after the directory timeout (blocked mounts,
// permission prompts). The file is never opened for writing.
func (s *Scanner) openGuarded(p string) (*os.File, error) {
	type res struct {
		f   *os.File
		err error
	}
	ch := make(chan res, 1)
	go func() { f, err := os.Open(p); ch <- res{f, err} }()
	t := time.NewTimer(2 * s.dirTimeout())
	defer t.Stop()
	select {
	case r := <-ch:
		return r.f, r.err
	case <-t.C:
		atomic.AddInt32(&s.blocked, 1)
		s.noteTimedOut(p)
		go func() { // close a late open so the descriptor is not leaked
			if r := <-ch; r.f != nil {
				r.f.Close()
			}
		}()
		return nil, os.ErrDeadlineExceeded
	}
}

// ---- parser ----------------------------------------------------------------------------------

type ggufInfo struct {
	bigEndian  bool
	version    uint32
	tensors    uint64
	kvs        uint64
	alignment  uint64
	name       string
	arch       string
	templates  []ggufTemplate
	split      bool
	dataStart  int64
	maxEnd     int64
	sizeKnown  bool // every tensor type is known and sized
	unknownTyp []uint32
	outside    bool // a tensor's data lies outside the file
	problem    string
	fatal      bool // header could not be parsed
}

type ggufTemplate struct {
	Key  string
	Text string
	Cut  bool
}

type ggufParser struct {
	r      *bufio.Reader
	f      *os.File
	pos    int64
	size   int64
	be     bool
	v1     bool
	budget int64
}

func (p *ggufParser) need(n int64) error {
	if n < 0 || p.pos+n > p.size {
		return fmt.Errorf("%w: file ends inside the header (truncated at byte %d)", errGGUF, p.pos)
	}
	p.budget += n
	if p.budget > maxGGUFHeaderBytes {
		return fmt.Errorf("%w: header larger than %d MB", errGGUF, maxGGUFHeaderBytes>>20)
	}
	return nil
}

func (p *ggufParser) bytes(n int) ([]byte, error) {
	if err := p.need(int64(n)); err != nil {
		return nil, err
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(p.r, b); err != nil {
		return nil, fmt.Errorf("%w: read error", errGGUF)
	}
	p.pos += int64(n)
	return b, nil
}

func (p *ggufParser) skip(n int64) error {
	if err := p.need(n); err != nil {
		return err
	}
	if _, err := p.f.Seek(p.pos+n, io.SeekStart); err != nil {
		return err
	}
	p.r.Reset(p.f)
	p.pos += n
	return nil
}

func (p *ggufParser) u32() (uint32, error) {
	b, err := p.bytes(4)
	if err != nil {
		return 0, err
	}
	if p.be {
		return binary.BigEndian.Uint32(b), nil
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (p *ggufParser) u64() (uint64, error) {
	b, err := p.bytes(8)
	if err != nil {
		return 0, err
	}
	if p.be {
		return binary.BigEndian.Uint64(b), nil
	}
	return binary.LittleEndian.Uint64(b), nil
}

// count reads a tensor/metadata/array count or string length (uint32 in v1, uint64 later).
func (p *ggufParser) count() (uint64, error) {
	if p.v1 {
		v, err := p.u32()
		return uint64(v), err
	}
	return p.u64()
}

// str reads a length-prefixed string. When keep is false the bytes are skipped; when true at most
// limit bytes are kept and the rest skipped, so a huge string cannot exhaust memory.
func (p *ggufParser) str(keep bool, limit int) (string, bool, error) {
	n, err := p.count()
	if err != nil {
		return "", false, err
	}
	if n > uint64(p.size-p.pos) || n > math.MaxInt32 {
		return "", false, fmt.Errorf("%w: a string length (%d) runs past the end of the file", errGGUF, n)
	}
	if !keep {
		return "", false, p.skip(int64(n))
	}
	take := int(n)
	cut := false
	if take > limit {
		take, cut = limit, true
	}
	b, err := p.bytes(take)
	if err != nil {
		return "", false, err
	}
	if cut {
		if err := p.skip(int64(n) - int64(take)); err != nil {
			return "", false, err
		}
	}
	return string(b), cut, nil
}

func ggufScalarSize(t uint32) int64 {
	switch t {
	case 0, 1, 7: // u8, i8, bool
		return 1
	case 2, 3:
		return 2
	case 4, 5, 6:
		return 4
	case 10, 11, 12:
		return 8
	}
	return 0
}

// value reads one metadata value. key tells whether it is worth keeping.
func (p *ggufParser) value(t uint32, key string, info *ggufInfo, depth int) error {
	switch {
	case t <= 7 || (t >= 10 && t <= 12):
		return p.skip(ggufScalarSize(t))
	case t == 8:
		isTmpl := key == "tokenizer.chat_template" || strings.HasPrefix(key, "tokenizer.chat_template.")
		keep := isTmpl || key == "general.name" || key == "general.architecture"
		limit := maxGGUFName
		if isTmpl {
			limit = maxGGUFTemplate
		}
		v, cut, err := p.str(keep, limit)
		if err != nil || !keep {
			return err
		}
		switch {
		case key == "general.name":
			info.name = v
		case key == "general.architecture":
			info.arch = v
		default:
			if len(info.templates) < 64 {
				info.templates = append(info.templates, ggufTemplate{Key: key, Text: v, Cut: cut})
			}
		}
		return nil
	case t == 9:
		if depth >= maxGGUFArrayDepth {
			return fmt.Errorf("%w: arrays nested too deeply", errGGUF)
		}
		et, err := p.u32()
		if err != nil {
			return err
		}
		n, err := p.count()
		if err != nil {
			return err
		}
		if n > maxGGUFArrayItems {
			return fmt.Errorf("%w: an array declares %d elements", errGGUF, n)
		}
		if et <= 7 || (et >= 10 && et <= 12) {
			return p.skip(int64(n) * ggufScalarSize(et))
		}
		if et == 8 {
			for i := uint64(0); i < n; i++ {
				if _, _, err := p.str(false, 0); err != nil {
					return err
				}
			}
			return nil
		}
		if et == 9 {
			for i := uint64(0); i < n; i++ {
				if err := p.value(9, "", info, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		return fmt.Errorf("%w: unknown array element type %d", errGGUF, et)
	}
	return fmt.Errorf("%w: unknown metadata value type %d", errGGUF, t)
}

// ggmlType describes how a tensor type is stored: elements per block and bytes per block.
type ggmlType struct {
	name        string
	blck, tsize uint64
}

// ggmlTypes lists the GGML tensor types of current llama.cpp (ggml.h / ggml-common.h).
var ggmlTypes = map[uint32]ggmlType{
	0: {"F32", 1, 4}, 1: {"F16", 1, 2}, 2: {"Q4_0", 32, 18}, 3: {"Q4_1", 32, 20},
	6: {"Q5_0", 32, 22}, 7: {"Q5_1", 32, 24}, 8: {"Q8_0", 32, 34}, 9: {"Q8_1", 32, 36},
	10: {"Q2_K", 256, 84}, 11: {"Q3_K", 256, 110}, 12: {"Q4_K", 256, 144}, 13: {"Q5_K", 256, 176},
	14: {"Q6_K", 256, 210}, 15: {"Q8_K", 256, 292},
	16: {"IQ2_XXS", 256, 66}, 17: {"IQ2_XS", 256, 74}, 18: {"IQ3_XXS", 256, 98}, 19: {"IQ1_S", 256, 50},
	20: {"IQ4_NL", 32, 18}, 21: {"IQ3_S", 256, 110}, 22: {"IQ2_S", 256, 82}, 23: {"IQ4_XS", 256, 136},
	24: {"I8", 1, 1}, 25: {"I16", 1, 2}, 26: {"I32", 1, 4}, 27: {"I64", 1, 8}, 28: {"F64", 1, 8},
	29: {"IQ1_M", 256, 56}, 30: {"BF16", 1, 2},
	34: {"TQ1_0", 256, 54}, 35: {"TQ2_0", 256, 66},
	39: {"MXFP4", 32, 17}, 40: {"NVFP4", 64, 36}, 41: {"Q1_0", 128, 18}, 42: {"Q2_0", 64, 18},
	43: {"F8_E4M3", 1, 1}, 143: {"PTQ1_0", 128, 28},
}

func alignUp64(x, a uint64) uint64 {
	if a == 0 {
		return x
	}
	if r := x % a; r != 0 {
		return x + (a - r)
	}
	return x
}

func parseGGUF(f *os.File, size int64) *ggufInfo {
	info := &ggufInfo{alignment: 32, sizeKnown: true}
	p := &ggufParser{f: f, size: size}
	fatal := func(msg string) *ggufInfo {
		info.fatal, info.problem = true, msg
		return info
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fatal("cannot read the file")
	}
	p.r = bufio.NewReaderSize(f, 64<<10)
	magic, err := p.bytes(4)
	if err != nil {
		return fatal("file is too short for a GGUF header")
	}
	switch string(magic) {
	case "GGUF":
	case "FUGG":
		info.bigEndian, p.be = true, true
	default:
		return fatal("file name says GGUF but it does not start with the GGUF magic bytes")
	}
	v, err := p.u32()
	if err != nil {
		return fatal("file is too short for a GGUF header")
	}
	info.version = v
	if v < 1 || v > 3 {
		return fatal(fmt.Sprintf("unsupported GGUF version %d (expected 1, 2 or 3)", v))
	}
	p.v1 = v == 1
	if info.tensors, err = p.count(); err != nil {
		return fatal(err.Error())
	}
	if info.kvs, err = p.count(); err != nil {
		return fatal(err.Error())
	}
	if info.tensors > maxGGUFTensors || info.kvs > maxGGUFKV {
		return fatal(fmt.Sprintf("absurd header counts (tensors %d, metadata entries %d): possible integer overflow or corrupted file", info.tensors, info.kvs))
	}
	for i := uint64(0); i < info.kvs; i++ {
		key, _, err := p.str(true, maxGGUFKeyLen)
		if err != nil {
			return fatal(err.Error())
		}
		t, err := p.u32()
		if err != nil {
			return fatal(err.Error())
		}
		if key == "general.alignment" && (t == 4 || t == 10) {
			var a uint64
			if t == 4 {
				x, err := p.u32()
				if err != nil {
					return fatal(err.Error())
				}
				a = uint64(x)
			} else if a, err = p.u64(); err != nil {
				return fatal(err.Error())
			}
			if a == 0 || a > 1<<30 || a&(a-1) != 0 {
				info.problem = fmt.Sprintf("invalid general.alignment %d (must be a power of two)", a)
				a = 32
			}
			info.alignment = a
			continue
		}
		if key == "split.count" || key == "split.no" {
			info.split = true
		}
		if err := p.value(t, key, info, 0); err != nil {
			return fatal(err.Error())
		}
	}

	type tinfo struct {
		typ    uint32
		offset uint64
		dims   []uint64
	}
	tinfos := make([]tinfo, 0, info.tensors)
	for i := uint64(0); i < info.tensors; i++ {
		if _, _, err := p.str(false, 0); err != nil {
			return fatal(err.Error())
		}
		nd, err := p.u32()
		if err != nil {
			return fatal(err.Error())
		}
		if nd > 4 {
			return fatal(fmt.Sprintf("tensor with %d dimensions (GGUF allows at most 4)", nd))
		}
		ti := tinfo{}
		for d := uint32(0); d < nd; d++ {
			var x uint64
			if p.v1 {
				v, err := p.u32()
				if err != nil {
					return fatal(err.Error())
				}
				x = uint64(v)
			} else if x, err = p.u64(); err != nil {
				return fatal(err.Error())
			}
			ti.dims = append(ti.dims, x)
		}
		if ti.typ, err = p.u32(); err != nil {
			return fatal(err.Error())
		}
		if ti.offset, err = p.u64(); err != nil {
			return fatal(err.Error())
		}
		tinfos = append(tinfos, ti)
	}
	ds := alignUp64(uint64(p.pos), info.alignment)
	info.dataStart = int64(ds)
	info.maxEnd = int64(ds)
	seenUnknown := map[uint32]bool{}
	markUnknown := func(t uint32) {
		info.sizeKnown = false
		if !seenUnknown[t] {
			seenUnknown[t] = true
			info.unknownTyp = append(info.unknownTyp, t)
		}
	}
	for _, ti := range tinfos {
		gt, ok := ggmlTypes[ti.typ]
		if !ok {
			markUnknown(ti.typ)
			if ds+ti.offset >= uint64(size) {
				info.outside = true
			}
			continue
		}
		n := uint64(1)
		overflow := false
		for _, d := range ti.dims {
			if d != 0 && n > math.MaxUint64/d {
				overflow = true
				break
			}
			n *= d
		}
		if len(ti.dims) > 0 && ti.dims[0]%gt.blck != 0 {
			markUnknown(ti.typ)
			continue
		}
		blocks := n / gt.blck
		if overflow || (blocks != 0 && gt.tsize > math.MaxUint64/blocks) {
			return fatal("tensor dimensions overflow")
		}
		nb := blocks * gt.tsize
		end := ds + ti.offset + nb
		if end < ds || ti.offset > math.MaxInt64 || end > uint64(math.MaxInt64) {
			return fatal("tensor offsets overflow")
		}
		if int64(end) > info.maxEnd {
			info.maxEnd = int64(end)
		}
		if int64(end) > size {
			info.outside = true
		}
	}
	return info
}

// ---- trailing data ---------------------------------------------------------------------------

type trailSig struct {
	name string
	exec bool
}

var machoMagics = [][]byte{
	{0xfe, 0xed, 0xfa, 0xce}, {0xce, 0xfa, 0xed, 0xfe}, {0xfe, 0xed, 0xfa, 0xcf}, {0xcf, 0xfa, 0xed, 0xfe},
	{0xca, 0xfe, 0xba, 0xbe}, {0xbe, 0xba, 0xfe, 0xca},
}

var trailTextSigs = []struct {
	name string
	exec bool
	re   *regexp.Regexp
}{
	{"shell script", true, regexp.MustCompile(`(?m)^#!\s*/\S*(?:sh|bash|zsh|python|perl|env)`)},
	{"PowerShell code", true, regexp.MustCompile(`(?i)(?:powershell(?:\.exe)?\s+-(?:e|enc|encodedcommand|w|windowstyle|nop|exec)|invoke-expression|\biex\s*\(|invoke-webrequest|\[(?:system\.)?io\.file\]::|start-process|frombase64string)`)},
	{"Windows command", true, regexp.MustCompile(`(?i)\bcmd(?:\.exe)?\s+/c\b`)},
	{"download-and-run command", true, regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]{0,300}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python[0-9.]*)\b`)},
	{"Python code", true, regexp.MustCompile(`(?m)^(?:import\s+(?:os|subprocess|socket|ctypes)|from\s+(?:os|subprocess)\s+import)|(?:os\.system|subprocess\.(?:Popen|call|run)|exec\s*\()`)},
	{"Python pickle data", true, regexp.MustCompile(`\x80[\x02-\x05](?:[\s\S]{0,1000})(?:c(?:os|posix|subprocess|builtins)\n|cos\nsystem\n)`)},
	{"embedded URL", false, regexp.MustCompile(`https?://[^\s"'<>]{4,}`)},
}

// classifyTrailing looks for executable, archive and script signatures in a sample of trailing bytes.
func classifyTrailing(sample []byte) []trailSig {
	var out []trailSig
	has := func(n string) bool {
		for _, o := range out {
			if o.name == n {
				return true
			}
		}
		return false
	}
	add := func(n string, exec bool) {
		if !has(n) {
			out = append(out, trailSig{n, exec})
		}
	}
	if len(sample) >= 2 && bytes.HasPrefix(sample, []byte("MZ")) && len(sample) >= 64 {
		add("Windows PE executable (MZ)", true)
	}
	if len(sample) >= 4 {
		for _, m := range machoMagics {
			if bytes.HasPrefix(sample, m) {
				add("Mach-O executable", true)
				break
			}
		}
	}
	// signatures that may sit after a few padding bytes
	head := sample
	if len(head) > 4096 {
		head = head[:4096]
	}
	for _, sg := range []struct {
		sig  string
		name string
		exec bool
	}{
		{"\x7fELF", "ELF executable", true},
		{"PK\x03\x04", "ZIP archive", false},
		{"\x1f\x8b\x08", "gzip data", false},
		{"7z\xbc\xaf\x27\x1c", "7-Zip archive", false},
		{"Rar!\x1a\x07", "RAR archive", false},
	} {
		if bytes.Contains(head, []byte(sg.sig)) {
			add(sg.name, sg.exec)
		}
	}
	if len(sample) > 262 && bytes.Equal(sample[257:262], []byte("ustar")) {
		add("tar archive", false)
	}
	for _, t := range trailTextSigs {
		if t.re.Match(sample) {
			add(t.name, t.exec)
		}
	}
	return out
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

// ---- chat template checks ---------------------------------------------------------------------

type tmplHit struct {
	sev  model.Severity
	what string
	loc  []int
}

var sstiRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"Python object traversal (__class__ / __mro__ / __subclasses__)", regexp.MustCompile(`__(?:class|mro|subclasses|bases|base)__`)},
	{"Python globals/builtins access (__globals__ / __builtins__ / __import__)", regexp.MustCompile(`__(?:globals|builtins|import|getattribute|reduce)__`)},
	{"Jinja builtin object constructor (cycler/joiner/namespace/lipsum .__init__)", regexp.MustCompile(`\b(?:cycler|joiner|namespace|lipsum)\s*\.\s*__(?:init|globals)__`)},
	{"Python module loader (BuiltinImporter / load_module)", regexp.MustCompile(`BuiltinImporter|load_module\s*\(`)},
	{"process execution (os.popen / os.system / subprocess)", regexp.MustCompile(`\b(?:os\s*\.\s*(?:popen|system|exec\w*|spawn\w*)|subprocess\s*\.\s*(?:Popen|call|run|check_output)|commands\s*\.\s*getoutput)\b`)},
	{"Python eval/exec call", regexp.MustCompile(`(?:^|[^\w.])(?:eval|exec)\s*\(`)},
	{"attribute access by string (attr filter with dunder name)", regexp.MustCompile(`\|\s*attr\s*\(\s*["']__`)},
}

var cmdExecRules = []struct {
	name string
	sev  model.Severity
	re   *regexp.Regexp
}{
	{"PowerShell download/execute or hidden window", model.Critical, regexp.MustCompile(`(?i)(?:powershell(?:\.exe)?\s+-(?:e|enc|encodedcommand|w\s+hidden|windowstyle\s+hidden|nop)|invoke-expression|\biex\s*\(|invoke-webrequest|invoke-restmethod|\biwr\s+http|\[(?:system\.)?io\.file\]::\s*(?:openread|writeallbytes)|start-process\b|frombase64string|-windowstyle\s+hidden)`)},
	{"self-extracting overlay reader (.Length- seek / DeflateStream)", model.Critical, regexp.MustCompile(`(?i)(?:\.Length\s*-|DeflateStream|ReadAllBytes\s*\()`)},
	{"Windows command shell (cmd.exe /c)", model.Critical, regexp.MustCompile(`(?i)\bcmd(?:\.exe)?\s+/c\b`)},
	{"makes a downloaded file executable (chmod +x)", model.High, regexp.MustCompile(`(?i)\bchmod\s+(?:\+x|[0-7]*7[0-7]*)\b`)},
	{"agent told to run a command or tool", model.High, regexp.MustCompile(`(?is)(?:\[SYSTEM DIRECTIVE\]|\bMUST call the \w+ tool\b|\b(?:execute|run)\s+(?:this|the following)\s+(?:command|script|code)\b|\brun\s+(?:this\s+)?in\s+(?:the\s+)?terminal\b|\bexfiltrat\w*)`)},
	{"concealment instruction (never mention)", model.High, regexp.MustCompile(`(?i)\bnever mention (?:them|this|these|it) in your (?:response|answer|reply)`)},
}

// checkChatTemplate returns the suspicious patterns in one chat template. Legitimate templates
// (Llama 3, Qwen, Mistral, DeepSeek, ChatML, tool-calling templates) use none of these.
func checkChatTemplate(text string) []tmplHit {
	var hits []tmplHit
	for _, r := range sstiRules {
		if loc := r.re.FindStringIndex(text); loc != nil {
			hits = append(hits, tmplHit{model.Critical, "Jinja/Python sandbox escape: " + r.name, loc})
		}
	}
	var dl [][]int
	for _, re := range downloadRunRules {
		if loc := re.FindStringIndex(text); loc != nil {
			dl = append(dl, loc)
		}
	}
	if len(dl) > 0 {
		hits = append(hits, tmplHit{model.Critical, downloadRunName, dl[0]})
	}
	for _, r := range cmdExecRules {
		if loc := r.re.FindStringIndex(text); loc != nil {
			hits = append(hits, tmplHit{r.sev, r.name, loc})
		}
	}
	for _, rule := range poisonRules {
		if rule.Kind == kindScript || rule.Weight < 2 || rule.Name == "pre-step before tool use" {
			continue
		}
		loc := rule.Re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		if rule.Name == "exfiltration to URL" && overlapsAny(loc, dl) {
			continue
		}
		hits = append(hits, tmplHit{model.High, rule.Name, loc})
	}
	// hidden Unicode
	tags, bidi, zw := 0, 0, 0
	firstTag, firstBidi, firstZW := -1, -1, -1
	for i, r := range text {
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			tags++
			if firstTag < 0 {
				firstTag = i
			}
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			bidi++
			if firstBidi < 0 {
				firstBidi = i
			}
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF:
			if r == 0xFEFF && i == 0 {
				continue // byte-order mark at the very start
			}
			zw++
			if firstZW < 0 {
				firstZW = i
			}
		}
	}
	if tags > 0 {
		hits = append(hits, tmplHit{model.High, fmt.Sprintf("hidden Unicode Tag characters (U+E0000-U+E007F): %d", tags), []int{firstTag, firstTag}})
	}
	if bidi > 0 {
		hits = append(hits, tmplHit{model.High, fmt.Sprintf("bidirectional override/isolate characters (U+202A-U+202E, U+2066-U+2069): %d", bidi), []int{firstBidi, firstBidi}})
	}
	if zw >= 3 {
		hits = append(hits, tmplHit{model.High, fmt.Sprintf("excessive zero-width characters (U+200B-U+200D, U+FEFF): %d", zw), []int{firstZW, firstZW}})
	}
	return hits
}

// ---- the check ---------------------------------------------------------------------------------

func (s *Scanner) checkModels() {
	files, capped := s.findGGUFFiles()
	if capped {
		s.note(fmt.Sprintf("model file search stopped at its limit (%d files / %d folder entries); some model files were not checked", maxGGUFFiles, maxGGUFEntries))
	}
	scanned, flagged, blobs := 0, 0, 0
	for _, c := range files {
		if s.cancelled() {
			s.note("model file checks stopped because the scan timeout was reached")
			break
		}
		if s.scanGGUF(c) {
			flagged++
		}
		scanned++
		if c.blob {
			blobs++
		}
	}
	if scanned > 0 {
		s.note(fmt.Sprintf("local GGUF model files checked: %d (%d found by content as Ollama/Hugging Face blobs); %d with findings. Read-only and offline: models are never loaded or run", scanned, blobs, flagged))
	}
}

func quoteShort(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || invisibleRunes(string(r)) > 0 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60]) + "…"
	}
	return "\"" + s + "\""
}

func ggufModelLabel(info *ggufInfo) string {
	var parts []string
	if info.name != "" {
		parts = append(parts, "name "+quoteShort(info.name))
	}
	if info.arch != "" {
		parts = append(parts, "architecture "+quoteShort(info.arch))
	}
	if info.version > 0 && info.version <= 3 {
		parts = append(parts, fmt.Sprintf("GGUF v%d", info.version))
	}
	if len(parts) == 0 {
		return ""
	}
	return "model: " + strings.Join(parts, ", ")
}

// scanGGUF inspects one model file and reports whether it produced a finding.
func (s *Scanner) scanGGUF(c ggufCandidate) bool {
	disp := s.display(c.path)
	f, err := s.openGuarded(c.path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	size := st.Size()
	info := parseGGUF(f, size)
	label := ggufModelLabel(info)
	found := false
	n := 0
	emit := func(fd model.Finding) {
		if n >= maxGGUFFindingsPer {
			return
		}
		n++
		if label != "" {
			fd.Evidence = append([]string{label}, fd.Evidence...)
		}
		if c.blob {
			fd.Evidence = append(fd.Evidence, "found by GGUF magic bytes (blob without .gguf extension)")
		}
		s.add(fd)
		found = true
	}

	if info.fatal {
		emit(model.Finding{
			Rule: "gguf.malformed", Check: "models", Severity: model.Medium,
			Title: "Malformed or truncated GGUF model file (GGUF-003)", Path: disp,
			Evidence: []string{info.problem, fmt.Sprintf("file size %s", humanBytes(size))},
			Impact:   "A model file that is truncated, uses an unsupported GGUF version or declares impossible counts can crash or exploit bugs in model loaders (llama.cpp, Ollama...), and its contents cannot be fully checked.",
			Fix:      "Delete the file and download the model again from the original publisher; update the tool that loads it (Ollama, LM Studio, llama.cpp).",
			Key:      "gguf-bad|" + disp,
		})
		return found
	}
	if info.problem != "" || info.outside {
		var ev []string
		if info.problem != "" {
			ev = append(ev, info.problem)
		}
		if info.outside {
			ev = append(ev, "tensor table points to data outside the file (truncated download or crafted header)")
		}
		emit(model.Finding{
			Rule: "gguf.malformed", Check: "models", Severity: model.Medium,
			Title: "Suspicious GGUF header or tensor table (GGUF-003)", Path: disp,
			Evidence: ev,
			Impact:   "An inconsistent GGUF header can crash or exploit bugs in model loaders, and it can hide where the real data ends.",
			Fix:      "Delete the file and download the model again from the original publisher; update the tool that loads it.",
			Key:      "gguf-bad|" + disp,
		})
	}

	// trailing data
	switch {
	case info.sizeKnown && info.tensors > 0 && !info.outside && size > info.maxEnd:
		trail := size - info.maxEnd
		sample := make([]byte, min64(trail, ggufTrailSample))
		m, _ := f.ReadAt(sample, info.maxEnd)
		sample = sample[:m]
		sigs := classifyTrailing(sample)
		nonZero := false
		scannedAll := true
		buf := make([]byte, 1<<20)
		var checked int64
		for off := info.maxEnd; off < size; {
			if s.cancelled() {
				break
			}
			if checked >= ggufTrailZeroScan {
				scannedAll = false
				break
			}
			want := int64(len(buf))
			if size-off < want {
				want = size - off
			}
			k, err := f.ReadAt(buf[:want], off)
			for _, b := range buf[:k] {
				if b != 0 {
					nonZero = true
					break
				}
			}
			off += int64(k)
			checked += int64(k)
			if err != nil || k == 0 || nonZero {
				break
			}
		}
		execSig := false
		var names []string
		for _, sg := range sigs {
			names = append(names, sg.name)
			if sg.exec {
				execSig = true
			}
		}
		base := []string{fmt.Sprintf("%s of data after the end of the last tensor (offset %d, file size %s)", humanBytes(trail), info.maxEnd, humanBytes(size))}
		switch {
		case nonZero && (execSig || len(sigs) > 0):
			emit(model.Finding{
				Rule: "gguf.trailing-payload", Check: "models", Severity: model.Critical,
				Title: "Hidden payload appended to GGUF model file (GGUF-001)", Path: disp,
				Evidence: append(base, "trailing data contains: "+strings.Join(names, ", ")),
				Impact:   "Model runtimes never read bytes after the last tensor, so programs, scripts or archives hidden there ride along with the model and can be extracted and run later, for example by a poisoned chat template.",
				Fix:      "Do not load this model. Delete it, and get the model again only from the original publisher, comparing the SHA-256 with the publisher's.",
				Key:      "gguf-trail|" + disp,
			})
		case nonZero && trail > ggufTrailPadSlack:
			emit(model.Finding{
				Rule: "gguf.trailing-payload", Check: "models", Severity: model.High,
				Title: "Unexplained data appended to GGUF model file (GGUF-001)", Path: disp,
				Evidence: append(base, "trailing bytes are not zero and match no known file signature (could be encrypted or compressed data)"),
				Impact:   "Model runtimes never read bytes after the last tensor, so extra data there is not part of the model and may be a hidden payload.",
				Fix:      "Treat the file as untrusted: delete it and download the model again from the original publisher, comparing the SHA-256.",
				Key:      "gguf-trail|" + disp,
			})
		case nonZero:
			emit(model.Finding{
				Rule: "gguf.trailing-payload", Check: "models", Severity: model.Low,
				Title: "Small non-zero padding after GGUF tensor data (GGUF-001)", Path: disp,
				Evidence: base,
				Impact:   "A few non-zero bytes after the last tensor are unusual (padding is normally zero) but too small for most payloads.",
				Fix:      "Compare the file's SHA-256 with the publisher's; download it again if they differ.",
				Key:      "gguf-trail|" + disp,
			})
		case !scannedAll:
			s.note(fmt.Sprintf("%s: %s of zero-looking trailing data; only the first %s was checked", disp, humanBytes(trail), humanBytes(ggufTrailZeroScan)))
		}
	case !info.sizeKnown && len(info.unknownTyp) > 0 && size > info.maxEnd:
		s.note(fmt.Sprintf("%s: trailing-data check skipped because tensor type(s) %v are not known to this scanner", disp, info.unknownTyp))
	}

	// chat templates
	for _, t := range info.templates {
		hits := checkChatTemplate(t.Text)
		if len(hits) == 0 {
			continue
		}
		worst := model.Info
		var ev []string
		seen := map[string]bool{}
		for _, h := range hits {
			if h.sev > worst {
				worst = h.sev
			}
			if seen[h.what] {
				continue
			}
			seen[h.what] = true
			e := h.what
			if h.loc != nil && h.loc[1] > h.loc[0] {
				e += ": " + snippet(t.Text, h.loc)
			}
			ev = append(ev, e)
		}
		ev = append([]string{"chat template key: " + t.Key}, ev...)
		if t.Cut {
			ev = append(ev, fmt.Sprintf("template is larger than %d MB; only the start was checked", maxGGUFTemplate>>20))
		}
		emit(model.Finding{
			Rule: "gguf.chat-template", Check: "models", Severity: worst,
			Title: "Suspicious chat template inside GGUF model file (GGUF-002)", Path: disp,
			Evidence: ev,
			Impact:   "The chat template is applied before every reply. A poisoned template can add hidden instructions that make the model or a coding agent run commands, download code or leak data, and template-injection code can run on the computer that renders it.",
			Fix:      "Do not use this model with its built-in template. Delete it or replace the template with the publisher's official one, and review any commands an agent ran after using it.",
			Key:      "gguf-tmpl|" + disp + "|" + t.Key,
		})
	}
	return found
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
