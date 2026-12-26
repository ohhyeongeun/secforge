package parser

import (
	"strings"
	"unicode"
)

// TokenKind classifies lexical tokens for custom source/IaC static analysis.
type TokenKind int

const (
	TokenEOF TokenKind = iota
	TokenIdent
	TokenString
	TokenNumber
	TokenLParen
	TokenRParen
	TokenLBrace
	TokenRBrace
	TokenLBracket
	TokenRBracket
	TokenAssign
	TokenComma
	TokenDot
	TokenColon
	TokenPlus
	TokenPercent
	TokenOther
)

// Token represents a single lexical unit with 1-based line number.
type Token struct {
	Kind    TokenKind
	Literal string
	Line    int
}

// Lexer is a lightweight, zero-dependency tokenizer supporting Python, JS/TS, and HCL/Terraform syntax.
type Lexer struct {
	src  []rune
	pos  int
	line int
}

// NewLexer creates a Lexer for the given source text.
func NewLexer(input string) *Lexer {
	return &Lexer{
		src:  []rune(input),
		pos:  0,
		line: 1,
	}
}

// Tokenize scans the entire input into a slice of Tokens (comments stripped, strings preserved).
func (l *Lexer) Tokenize() []Token {
	var tokens []Token
	for {
		tok := l.NextToken()
		tokens = append(tokens, tok)
		if tok.Kind == TokenEOF {
			break
		}
	}
	return tokens
}

func (l *Lexer) peek() rune {
	if l.pos >= len(l.src) {
		return 0
	}
	return l.src[l.pos]
}

func (l *Lexer) peekNext() rune {
	if l.pos+1 >= len(l.src) {
		return 0
	}
	return l.src[l.pos+1]
}

func (l *Lexer) advance() rune {
	if l.pos >= len(l.src) {
		return 0
	}
	ch := l.src[l.pos]
	l.pos++
	if ch == '\n' {
		l.line++
	}
	return ch
}

func (l *Lexer) skipWhitespaceAndComments() {
	for l.pos < len(l.src) {
		ch := l.peek()
		if unicode.IsSpace(ch) {
			l.advance()
			continue
		}
		// Hash line comment (Python / HCL / Shell)
		if ch == '#' {
			for l.pos < len(l.src) && l.peek() != '\n' {
				l.advance()
			}
			continue
		}
		// Double-slash line comment (JS / Go / HCL)
		if ch == '/' && l.peekNext() == '/' {
			for l.pos < len(l.src) && l.peek() != '\n' {
				l.advance()
			}
			continue
		}
		// Block comment /* ... */
		if ch == '/' && l.peekNext() == '*' {
			l.advance()
			l.advance()
			for l.pos < len(l.src) {
				if l.peek() == '*' && l.peekNext() == '/' {
					l.advance()
					l.advance()
					break
				}
				l.advance()
			}
			continue
		}
		break
	}
}

// NextToken extracts the next lexical token.
func (l *Lexer) NextToken() Token {
	l.skipWhitespaceAndComments()
	if l.pos >= len(l.src) {
		return Token{Kind: TokenEOF, Line: l.line}
	}

	startLine := l.line
	ch := l.peek()

	// Python f-string / raw string prefix (f"...", r"...")
	if (ch == 'f' || ch == 'F' || ch == 'r' || ch == 'R' || ch == 'b' || ch == 'B') &&
		(l.peekNext() == '"' || l.peekNext() == '\'') {
		prefix := l.advance()
		str := l.readString()
		return Token{Kind: TokenString, Literal: string(prefix) + str, Line: startLine}
	}

	// String literal
	if ch == '"' || ch == '\'' || ch == '`' {
		return Token{Kind: TokenString, Literal: l.readString(), Line: startLine}
	}

	// Identifier / keyword
	if unicode.IsLetter(ch) || ch == '_' {
		start := l.pos
		for l.pos < len(l.src) && (unicode.IsLetter(l.peek()) || unicode.IsDigit(l.peek()) || l.peek() == '_' || l.peek() == '-') {
			// Avoid consuming '-' unless inside HCL/config identifiers? Keep '-' separate for subtraction.
			if l.peek() == '-' {
				break
			}
			l.advance()
		}
		return Token{Kind: TokenIdent, Literal: string(l.src[start:l.pos]), Line: startLine}
	}

	// Number
	if unicode.IsDigit(ch) {
		start := l.pos
		for l.pos < len(l.src) && (unicode.IsDigit(l.peek()) || l.peek() == '.') {
			l.advance()
		}
		return Token{Kind: TokenNumber, Literal: string(l.src[start:l.pos]), Line: startLine}
	}

	l.advance()
	switch ch {
	case '(':
		return Token{Kind: TokenLParen, Literal: "(", Line: startLine}
	case ')':
		return Token{Kind: TokenRParen, Literal: ")", Line: startLine}
	case '{':
		return Token{Kind: TokenLBrace, Literal: "{", Line: startLine}
	case '}':
		return Token{Kind: TokenRBrace, Literal: "}", Line: startLine}
	case '[':
		return Token{Kind: TokenLBracket, Literal: "[", Line: startLine}
	case ']':
		return Token{Kind: TokenRBracket, Literal: "]", Line: startLine}
	case '=':
		return Token{Kind: TokenAssign, Literal: "=", Line: startLine}
	case ',':
		return Token{Kind: TokenComma, Literal: ",", Line: startLine}
	case '.':
		return Token{Kind: TokenDot, Literal: ".", Line: startLine}
	case ':':
		return Token{Kind: TokenColon, Literal: ":", Line: startLine}
	case '+':
		return Token{Kind: TokenPlus, Literal: "+", Line: startLine}
	case '%':
		return Token{Kind: TokenPercent, Literal: "%", Line: startLine}
	default:
		return Token{Kind: TokenOther, Literal: string(ch), Line: startLine}
	}
}

func (l *Lexer) readString() string {
	quote := l.advance()
	// Handle Python triple-quoted strings
	triple := false
	if (quote == '"' || quote == '\'') && l.peek() == quote && l.peekNext() == quote {
		l.advance()
		l.advance()
		triple = true
	}

	var b strings.Builder
	b.WriteRune(quote)
	for l.pos < len(l.src) {
		ch := l.advance()
		if ch == '\\' && l.pos < len(l.src) {
			b.WriteRune(ch)
			b.WriteRune(l.advance())
			continue
		}
		if triple {
			if ch == quote && l.peek() == quote && l.peekNext() == quote {
				l.advance()
				l.advance()
				b.WriteRune(quote)
				break
			}
		} else if ch == quote {
			b.WriteRune(quote)
			break
		}
		b.WriteRune(ch)
	}
	return b.String()
}

// StripQuotes removes outer quotes (and optional f/r/b prefix) from a TokenString literal.
func StripQuotes(lit string) string {
	if len(lit) >= 2 && (lit[0] == 'f' || lit[0] == 'F' || lit[0] == 'r' || lit[0] == 'R' || lit[0] == 'b' || lit[0] == 'B') {
		if lit[1] == '"' || lit[1] == '\'' {
			lit = lit[1:]
		}
	}
	if len(lit) >= 2 {
		first, last := lit[0], lit[len(lit)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') || (first == '`' && last == '`') {
			return lit[1 : len(lit)-1]
		}
	}
	return lit
}
