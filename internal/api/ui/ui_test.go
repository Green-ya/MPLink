package ui

import (
	"fmt"
	"strings"
	"testing"
)

// TestInlineScriptBalanced is a smoke test for the SPA's inline JavaScript:
// it lexes the <script> body and verifies that every bracket, brace and
// paren opened in code is closed in the right order, honouring strings,
// template literals (including ${...} nesting) and both comment styles.
// A single unbalanced paren kills the whole inline script in the browser
// (every function definition vanishes), and `go build` cannot catch it.
//
// Limitation: regex literals are not recognised (treated as division); the
// SPA does not use any.
func TestInlineScriptBalanced(t *testing.T) {
	html, err := FS.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	start := strings.Index(string(html), "<script>")
	end := strings.Index(string(html), "</script>")
	if start < 0 || end < 0 || end < start {
		t.Fatalf("script tag not found")
	}
	if err := checkJSBalance(string(html)[start+len("<script>") : end]); err != nil {
		t.Fatal(err)
	}
}

// TestJSBalanceChecker guards the guard: the lexer must accept well-formed
// constructs and reject typical breakage.
func TestJSBalanceChecker(t *testing.T) {
	ok := []string{
		`const a = f(1, [2, {x: 3}]);`,
		"const s = `hsl(${hue} 30% ${1 + f({a: [2]})}%)`;",
		`// comment with ( unbalanced
		 /* block ) comment */ f(")(");`,
		`const q = "don\\'t"; const w = 'a"(' + "b';";`,
	}
	for _, src := range ok {
		if err := checkJSBalance(src); err != nil {
			t.Fatalf("valid script rejected: %v\n%s", err, src)
		}
	}
	bad := []string{
		"foo(bar(1);\nfoo2(2);",    // missing ) — the outage this test prevents
		"foo(1]);",                 // mismatched closer
		"const s = `unclosed ${x;", // unclosed template expression
		"const s = 'unterminated",  // unterminated string
		"f(1); }",                  // stray closer
	}
	for _, src := range bad {
		if err := checkJSBalance(src); err == nil {
			t.Fatalf("broken script accepted:\n%s", src)
		}
	}
}

// checkJSBalance lexes JavaScript source and reports the first unbalanced
// bracket. Strings, template literals (with nested ${...} expressions) and
// both comment styles are honoured. Regex literals are not recognised.
func checkJSBalance(src string) error {
	type frame struct {
		br   byte // the opening bracket
		line int
	}
	const (
		modeCode = iota
		modeLineComment
		modeBlockComment
		modeSingle
		modeDouble
		modeTemplate
	)
	mode := modeCode
	var stack []frame
	// tmplDepths records the bracket-stack depth right after the '{' of each
	// open template ${...} expression; when a '}' pops the stack back below
	// that depth, the expression is over and template mode resumes.
	var tmplDepths []int
	line := 1

	push := func(b byte) { stack = append(stack, frame{br: b, line: line}) }
	pop := func(want byte) error {
		if len(stack) == 0 {
			return fmt.Errorf("line %d: stray %q", line, want)
		}
		top := stack[len(stack)-1]
		pair := map[byte]byte{')': '(', ']': '[', '}': '{'}
		if top.br != pair[want] {
			return fmt.Errorf("line %d: %q closes %q from line %d", line, want, top.br, top.line)
		}
		stack = stack[:len(stack)-1]
		return nil
	}

	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '\n' {
			line++
			if mode == modeLineComment {
				mode = modeCode
			}
			continue
		}
		switch mode {
		case modeLineComment:
			continue
		case modeBlockComment:
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				mode = modeCode
				i++
			}
			continue
		case modeSingle, modeDouble:
			quote := byte('\'')
			if mode == modeDouble {
				quote = '"'
			}
			if c == '\\' {
				i++
			} else if c == quote {
				mode = modeCode
			}
			continue
		case modeTemplate:
			switch c {
			case '\\':
				i++
			case '`':
				mode = modeCode
			case '$':
				if i+1 < len(src) && src[i+1] == '{' {
					push('{')
					tmplDepths = append(tmplDepths, len(stack))
					mode = modeCode
					i++
				}
			}
			continue
		}

		// modeCode
		switch c {
		case '/':
			if i+1 < len(src) && src[i+1] == '/' {
				mode = modeLineComment
				i++
			} else if i+1 < len(src) && src[i+1] == '*' {
				mode = modeBlockComment
				i++
			}
		case '\'':
			mode = modeSingle
		case '"':
			mode = modeDouble
		case '`':
			mode = modeTemplate
		case '(', '[', '{':
			push(c)
		case ')', ']':
			if err := pop(c); err != nil {
				return err
			}
		case '}':
			if err := pop(c); err != nil {
				return err
			}
			if len(tmplDepths) > 0 && len(stack) == tmplDepths[len(tmplDepths)-1]-1 {
				tmplDepths = tmplDepths[:len(tmplDepths)-1]
				mode = modeTemplate
			}
		}
	}

	if mode != modeCode {
		return fmt.Errorf("unterminated literal/comment at EOF (mode %d)", mode)
	}
	if len(tmplDepths) != 0 {
		return fmt.Errorf("unclosed template expression at EOF")
	}
	if len(stack) != 0 {
		return fmt.Errorf("unclosed %q from line %d", stack[len(stack)-1].br, stack[len(stack)-1].line)
	}
	return nil
}
