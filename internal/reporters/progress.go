package reporters

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"caly/internal/core"
)

type activeTask struct {
	module string
	target string
	start  time.Time
}

// LiveProgress renders a single updating status line with a live millisecond counter.
type LiveProgress struct {
	w         io.Writer
	enabled   bool
	interval  time.Duration
	mu        sync.Mutex
	active    map[string]activeTask
	order     []string
	completed int
	total     int
	lastLen   int
	started   bool
	stopCh    chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

func isCharDevice(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func NewLiveProgress(w io.Writer, enabled bool) *LiveProgress {
	return &LiveProgress{
		w:        w,
		enabled:  enabled && isCharDevice(w),
		interval: 40 * time.Millisecond,
		active:   make(map[string]activeTask),
		stopCh:   make(chan struct{}),
	}
}

func (p *LiveProgress) HandleEvent(ev core.ProgressEvent) {
	if !p.enabled {
		return
	}

	key := ev.Target + "|" + ev.Module
	p.mu.Lock()
	defer p.mu.Unlock()

	if ev.Total > p.total {
		p.total = ev.Total
	}

	if !ev.Done {
		if _, exists := p.active[key]; !exists {
			p.order = append(p.order, key)
		}
		p.active[key] = activeTask{
			module: ev.Module,
			target: ev.Target,
			start:  time.Now(),
		}
		return
	}

	delete(p.active, key)
	if ev.Completed > p.completed {
		p.completed = ev.Completed
	}
}

func (p *LiveProgress) formatLine(now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()

	// prune completed keys from the front of the queue so the oldest running task stays visible
	for len(p.order) > 0 {
		if _, ok := p.active[p.order[0]]; ok {
			break
		}
		p.order = p.order[1:]
	}

	if len(p.order) == 0 {
		return ""
	}

	current := p.active[p.order[0]]
	elapsedMS := now.Sub(current.start).Milliseconds()
	if elapsedMS < 0 {
		elapsedMS = 0
	}

	var b strings.Builder
	fmt.Fprintf(&b, "current task: %s %dms", current.module, elapsedMS)
	if current.target != "" {
		fmt.Fprintf(&b, " (%s)", current.target)
	}
	if extra := len(p.active) - 1; extra > 0 {
		fmt.Fprintf(&b, " (+%d running)", extra)
	}
	if p.total > 0 {
		fmt.Fprintf(&b, " [%d/%d]", p.completed, p.total)
	}
	return b.String()
}

func (p *LiveProgress) render(now time.Time) {
	line := p.formatLine(now)
	if line == "" {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	runeLen := utf8.RuneCountInString(line)
	pad := 0
	if p.lastLen > runeLen {
		pad = p.lastLen - runeLen
	}
	p.lastLen = runeLen
	// pad with spaces instead of ansi clear codes for compatibility with legacy cmd.exe
	fmt.Fprintf(p.w, "\r%s%s", line, strings.Repeat(" ", pad))
}

func (p *LiveProgress) Start() {
	if !p.enabled {
		return
	}
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return
	}
	p.started = true
	p.mu.Unlock()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		ticker := time.NewTicker(p.interval)
		defer ticker.Stop()
		for {
			select {
			case <-p.stopCh:
				return
			case now := <-ticker.C:
				p.render(now)
			}
		}
	}()
}

func (p *LiveProgress) Stop() {
	if !p.enabled {
		return
	}
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
	p.wg.Wait()

	p.mu.Lock()
	clearLen := p.lastLen
	p.lastLen = 0
	p.mu.Unlock()

	if clearLen > 0 {
		fmt.Fprintf(p.w, "\r%s\r", strings.Repeat(" ", clearLen))
	}
}
