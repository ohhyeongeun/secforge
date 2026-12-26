package sast

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ohhyeongeun/secforge/internal/engine"
	"github.com/ohhyeongeun/secforge/internal/model"
	sfparser "github.com/ohhyeongeun/secforge/internal/parser"
)

// Engine implements AST-based (Go) and custom Lexer-based (Python/JS/TS) static analysis with taint tracking.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string     { return "sast" }
func (e *Engine) Category() string { return "SAST" }
func (e *Engine) Description() string {
	return "AST & custom lexer static analyzer with intra-procedural taint tracking (Go, Python, JS/TS)"
}

func (e *Engine) Scan(ctx context.Context, cfg engine.ScanConfig) ([]model.Finding, error) {
	var findings []model.Finding
	counter := 0

	err := filepath.WalkDir(cfg.TargetDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "node_modules" || base == "vendor" || base == ".venv" {
				return filepath.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		rel, _ := filepath.Rel(cfg.TargetDir, path)
		if rel == "" {
			rel = path
		}

		switch ext {
		case ".go":
			// Skip Go test files to reduce noise unless inside testbed
			if strings.HasSuffix(path, "_test.go") {
				return nil
			}
			res := scanGoFile(path, rel, &counter)
			findings = append(findings, res...)
		case ".py", ".js", ".ts", ".jsx", ".tsx":
			res := scanTokenizedFile(path, rel, ext, &counter)
			findings = append(findings, res...)
		}
		return nil
	})
	return findings, err
}

// scanGoFile performs Go AST + intra-procedural taint analysis using go/parser and go/ast.
func scanGoFile(absPath, relPath string, counter *int) []model.Finding {
	srcBytes, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(srcBytes), "\r\n", "\n"), "\n")

	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, absPath, srcBytes, parser.ParseComments)
	if err != nil {
		return nil
	}

	var findings []model.Finding
	add := func(ruleID, title, desc string, sev model.Severity, line int, cwe, rem string) {
		*counter++
		snippet := ""
		if line >= 1 && line <= len(lines) {
			snippet = strings.TrimSpace(lines[line-1])
		}
		findings = append(findings, model.Finding{
			ID:          fmt.Sprintf("SAST-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "SAST",
			SourceTool:  "SecForge-SAST",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			CWE:         cwe,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	// 1. Check weak cryptographic imports
	weakImports := map[string]string{
		`"crypto/md5"`:  "MD5 is cryptographically broken and vulnerable to collision attacks.",
		`"crypto/sha1"`: "SHA-1 is deprecated and vulnerable to chosen-prefix collisions.",
		`"crypto/des"`:  "DES/3DES has insufficient key length and block size.",
		`"crypto/rc4"`:  "RC4 stream cipher is insecure and prohibited by RFC 7465.",
	}
	for _, imp := range fileAST.Imports {
		if msg, bad := weakImports[imp.Path.Value]; bad {
			pos := fset.Position(imp.Pos())
			add("SAST-GO-001", "Weak Cryptographic Algorithm Import", msg,
				model.SeverityMedium, pos.Line, "CWE-327",
				"Use SHA-256/SHA-3 for hashing and AES-GCM or ChaCha20-Poly1305 for encryption.")
		}
	}

	// 2. Track tainted variables within each function body
	taintedVars := make(map[string]bool)

	ast.Inspect(fileAST, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			// Check if RHS reads from user-controlled HTTP/OS sources or propagates taint
			isTainted := false
			for _, rhs := range node.Rhs {
				if exprIsTainted(rhs, taintedVars) {
					isTainted = true
				}
			}
			for idx, lhs := range node.Lhs {
				if ident, ok := lhs.(*ast.Ident); ok {
					if isTainted {
						taintedVars[ident.Name] = true
					}
					// Check hardcoded secret assignments
					if idx < len(node.Rhs) {
						if lit, ok := node.Rhs[idx].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							val := strings.Trim(lit.Value, "\"`")
							if isHardcodedSecret(ident.Name, val) {
								pos := fset.Position(lit.Pos())
								add("SAST-GO-002", "Hardcoded Secret or Credential",
									fmt.Sprintf("Variable '%s' appears to contain a hardcoded secret.", ident.Name),
									model.SeverityCritical, pos.Line, "CWE-798",
									"Load secrets from environment variables or a secret manager (Vault, AWS Secrets Manager).")
							}
						}
					}
				}
			}

		case *ast.ValueSpec:
			for idx, name := range node.Names {
				if idx < len(node.Values) {
					if lit, ok := node.Values[idx].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						val := strings.Trim(lit.Value, "\"`")
						if isHardcodedSecret(name.Name, val) {
							pos := fset.Position(lit.Pos())
							add("SAST-GO-002", "Hardcoded Secret or Credential",
								fmt.Sprintf("Constant/variable '%s' contains a hardcoded credential or API key.", name.Name),
								model.SeverityCritical, pos.Line, "CWE-798",
								"Remove hardcoded secrets from source code and rotate exposed credentials immediately.")
						}
					}
				}
			}

		case *ast.KeyValueExpr:
			// Detect tls.Config{InsecureSkipVerify: true}
			if key, ok := node.Key.(*ast.Ident); ok && key.Name == "InsecureSkipVerify" {
				if val, ok := node.Value.(*ast.Ident); ok && val.Name == "true" {
					pos := fset.Position(node.Pos())
					add("SAST-GO-003", "TLS Certificate Verification Disabled",
						"InsecureSkipVerify is set to true, exposing connections to Man-in-the-Middle (MITM) attacks.",
						model.SeverityHigh, pos.Line, "CWE-295",
						"Remove InsecureSkipVerify: true and configure a valid CA certificate pool.")
				}
			}

		case *ast.CallExpr:
			callName := resolveCallName(node.Fun)
			pos := fset.Position(node.Pos())

			// SQL Injection sink: db.Query / db.Exec / db.QueryRow with string concat or fmt.Sprintf
			if isSQLSink(callName) && len(node.Args) > 0 {
				queryArg := node.Args[0]
				if containsDynamicSQL(queryArg, taintedVars) {
					add("SAST-GO-004", "Potential SQL Injection (AST Taint Flow)",
						fmt.Sprintf("Dynamic string construction flows into SQL sink '%s'.", callName),
						model.SeverityCritical, pos.Line, "CWE-89",
						"Use parameterized queries (e.g. db.Query(\"SELECT ... WHERE id = ?\", id)) instead of string concatenation.")
				}
			}

			// Command Injection sink: exec.Command with tainted argument or shell invocation
			if callName == "exec.Command" || callName == "exec.CommandContext" {
				for _, arg := range node.Args {
					if exprIsTainted(arg, taintedVars) || isShellFlag(arg) {
						add("SAST-GO-005", "Potential OS Command Injection",
							fmt.Sprintf("Untrusted input or shell execution passed to '%s'.", callName),
							model.SeverityCritical, pos.Line, "CWE-78",
							"Avoid invoking shells ('sh -c'). Pass fixed binaries and strictly validate/allowlist arguments.")
						break
					}
				}
			}
		}
		return true
	})

	return findings
}

func resolveCallName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return resolveCallName(e.X) + "." + e.Sel.Name
	}
	return ""
}

func exprIsTainted(expr ast.Expr, tainted map[string]bool) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		switch v := n.(type) {
		case *ast.Ident:
			if tainted[v.Name] {
				found = true
				return false
			}
		case *ast.CallExpr:
			name := resolveCallName(v.Fun)
			lower := strings.ToLower(name)
			if strings.Contains(lower, "formvalue") ||
				strings.Contains(lower, "query") && strings.Contains(lower, "get") ||
				strings.Contains(lower, "header.get") ||
				strings.Contains(lower, "readall") {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if v.Sel.Name == "Args" || v.Sel.Name == "Body" || v.Sel.Name == "RawQuery" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isSQLSink(callName string) bool {
	lower := strings.ToLower(callName)
	return strings.HasSuffix(lower, ".query") ||
		strings.HasSuffix(lower, ".queryrow") ||
		strings.HasSuffix(lower, ".exec") ||
		strings.HasSuffix(lower, ".querycontext") ||
		strings.HasSuffix(lower, ".execcontext")
}

func containsDynamicSQL(expr ast.Expr, tainted map[string]bool) bool {
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return true
		}
	case *ast.CallExpr:
		if resolveCallName(e.Fun) == "fmt.Sprintf" {
			return true
		}
	case *ast.Ident:
		return tainted[e.Name]
	}
	return false
}

func isShellFlag(expr ast.Expr) bool {
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		v := strings.Trim(lit.Value, "\"`")
		return v == "-c" || v == "/c" || v == "sh" || v == "bash" || v == "cmd"
	}
	return false
}

// scanTokenizedFile uses our custom zero-dependency Lexer to analyze Python and JS/TS files.
func scanTokenizedFile(absPath, relPath, ext string, counter *int) []model.Finding {
	srcBytes, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	content := string(srcBytes)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	tokens := sfparser.NewLexer(content).Tokenize()

	var findings []model.Finding
	add := func(ruleID, title, desc string, sev model.Severity, line int, cwe, rem string) {
		*counter++
		snippet := ""
		if line >= 1 && line <= len(lines) {
			snippet = strings.TrimSpace(lines[line-1])
		}
		findings = append(findings, model.Finding{
			ID:          fmt.Sprintf("SAST-%04d", *counter),
			RuleID:      ruleID,
			Title:       title,
			Description: desc,
			Severity:    sev,
			Category:    "SAST",
			SourceTool:  "SecForge-SAST",
			Location:    model.Location{File: relPath, StartLine: line, EndLine: line, Snippet: snippet},
			CWE:         cwe,
			Remediation: rem,
			Confidence:  "HIGH",
		})
	}

	for i := 0; i < len(tokens)-1; i++ {
		tok := tokens[i]

		// 1. Hardcoded secret assignment: IDENT = "secret..."
		if tok.Kind == sfparser.TokenIdent && i+2 < len(tokens) &&
			tokens[i+1].Kind == sfparser.TokenAssign && tokens[i+2].Kind == sfparser.TokenString {
			val := sfparser.StripQuotes(tokens[i+2].Literal)
			if isHardcodedSecret(tok.Literal, val) {
				add("SAST-GEN-001", "Hardcoded Secret or API Key",
					fmt.Sprintf("Identifier '%s' is assigned a hardcoded secret literal.", tok.Literal),
					model.SeverityCritical, tok.Line, "CWE-798",
					"Store secrets in environment variables or a dedicated secret vault instead of source code.")
			}
		}

		// 2. Dangerous function calls: eval(...), exec(...)
		if tok.Kind == sfparser.TokenIdent && tokens[i+1].Kind == sfparser.TokenLParen {
			if tok.Literal == "eval" || tok.Literal == "exec" {
				// Avoid flagging method calls like regex.exec() unless standalone
				if i == 0 || tokens[i-1].Kind != sfparser.TokenDot {
					add("SAST-PY-001", "Arbitrary Code Execution via eval/exec",
						fmt.Sprintf("Direct call to '%s()' allows arbitrary code execution if input is attacker-controlled.", tok.Literal),
						model.SeverityCritical, tok.Line, "CWE-95",
						"Avoid eval/exec; use ast.literal_eval() in Python or JSON.parse() in JavaScript.")
				}
			}
		}

		// 3. Qualified dangerous calls: pickle.loads, os.system, yaml.load, subprocess.run(..., shell=True), cursor.execute(f"SELECT ...")
		if tok.Kind == sfparser.TokenIdent && i+3 < len(tokens) &&
			tokens[i+1].Kind == sfparser.TokenDot &&
			tokens[i+2].Kind == sfparser.TokenIdent &&
			tokens[i+3].Kind == sfparser.TokenLParen {

			obj, fn := tok.Literal, tokens[i+2].Literal
			argTokens := collectCallArgs(tokens, i+3)

			switch {
			case obj == "pickle" && (fn == "loads" || fn == "load"):
				add("SAST-PY-002", "Insecure Deserialization (pickle)",
					"Deserializing untrusted data with Python pickle enables Remote Code Execution (RCE).",
					model.SeverityCritical, tok.Line, "CWE-502",
					"Use safe serialization formats such as JSON or Protobuf.")

			case obj == "os" && (fn == "system" || fn == "popen"):
				add("SAST-PY-003", "OS Command Injection Risk (os.system)",
					fmt.Sprintf("'%s.%s()' invokes a system shell and is prone to command injection.", obj, fn),
					model.SeverityHigh, tok.Line, "CWE-78",
					"Use subprocess.run([...], shell=False) with an argument list.")

			case obj == "subprocess" && hasShellTrue(argTokens):
				add("SAST-PY-004", "Subprocess Invoked with shell=True",
					fmt.Sprintf("'subprocess.%s()' called with shell=True enables shell metacharacter injection.", fn),
					model.SeverityHigh, tok.Line, "CWE-78",
					"Set shell=False and pass command arguments as a list.")

			case obj == "yaml" && fn == "load" && !containsIdent(argTokens, "SafeLoader"):
				add("SAST-PY-005", "Unsafe YAML Deserialization",
					"yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
					model.SeverityHigh, tok.Line, "CWE-502",
					"Use yaml.safe_load() or pass Loader=yaml.SafeLoader.")

			case fn == "execute" && hasDynamicSQLTokens(argTokens):
				add("SAST-PY-006", "Potential SQL Injection in execute()",
					"SQL query appears to be built with f-string, string concatenation, or % formatting.",
					model.SeverityCritical, tok.Line, "CWE-89",
					"Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)).")
			}
		}

		// 4. JS/TS XSS sink: innerHTML = ...
		if (ext == ".js" || ext == ".ts" || ext == ".jsx" || ext == ".tsx") &&
			tok.Kind == sfparser.TokenIdent && tok.Literal == "innerHTML" &&
			tokens[i+1].Kind == sfparser.TokenAssign {
			add("SAST-JS-001", "DOM-based XSS Sink (innerHTML)",
				"Direct assignment to innerHTML can lead to Cross-Site Scripting (XSS).",
				model.SeverityHigh, tok.Line, "CWE-79",
				"Use textContent or sanitize HTML with DOMPurify before rendering.")
		}
	}

	return findings
}

func collectCallArgs(tokens []sfparser.Token, lparenIdx int) []sfparser.Token {
	depth := 0
	var out []sfparser.Token
	for i := lparenIdx; i < len(tokens); i++ {
		if tokens[i].Kind == sfparser.TokenLParen {
			depth++
			if depth == 1 {
				continue
			}
		} else if tokens[i].Kind == sfparser.TokenRParen {
			depth--
			if depth == 0 {
				break
			}
		}
		out = append(out, tokens[i])
	}
	return out
}

func hasShellTrue(args []sfparser.Token) bool {
	for i := 0; i+2 < len(args); i++ {
		if args[i].Literal == "shell" && args[i+1].Kind == sfparser.TokenAssign && args[i+2].Literal == "True" {
			return true
		}
	}
	return false
}

func containsIdent(args []sfparser.Token, name string) bool {
	for _, t := range args {
		if t.Kind == sfparser.TokenIdent && t.Literal == name {
			return true
		}
	}
	return false
}

func hasDynamicSQLTokens(args []sfparser.Token) bool {
	hasSQLKeyword := false
	hasDynamic := false
	for _, t := range args {
		if t.Kind == sfparser.TokenString {
			upper := strings.ToUpper(t.Literal)
			if strings.Contains(upper, "SELECT ") || strings.Contains(upper, "INSERT ") ||
				strings.Contains(upper, "UPDATE ") || strings.Contains(upper, "DELETE ") {
				hasSQLKeyword = true
			}
			if strings.HasPrefix(t.Literal, "f\"") || strings.HasPrefix(t.Literal, "f'") ||
				strings.HasPrefix(t.Literal, "F\"") || strings.HasPrefix(t.Literal, "F'") {
				hasDynamic = true
			}
		}
		if t.Kind == sfparser.TokenPlus || t.Kind == sfparser.TokenPercent {
			hasDynamic = true
		}
	}
	return hasSQLKeyword && hasDynamic
}

func isHardcodedSecret(varName, val string) bool {
	if len(val) < 8 {
		return false
	}
	// Pattern-based known token prefixes
	if strings.HasPrefix(val, "AKIA") && len(val) >= 16 {
		return true
	}
	if strings.HasPrefix(val, "ghp_") || strings.HasPrefix(val, "sk-") || strings.Contains(val, "BEGIN PRIVATE KEY") {
		return true
	}
	// Heuristic based on variable name + non-placeholder literal
	lowerName := strings.ToLower(varName)
	lowerVal := strings.ToLower(val)
	if strings.Contains(lowerVal, "example") || strings.Contains(lowerVal, "placeholder") || strings.Contains(lowerVal, "changeme") {
		return false
	}
	sensitiveNames := []string{"password", "passwd", "secret", "apikey", "api_key", "token", "private_key", "aws_secret"}
	for _, kw := range sensitiveNames {
		if strings.Contains(lowerName, kw) {
			return true
		}
	}
	return false
}
