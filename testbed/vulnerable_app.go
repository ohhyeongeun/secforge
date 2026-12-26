package testbed

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

// Intentional vulnerabilities for SecForge SAST verification (DO NOT DEPLOY).
const awsAccessKey = "AKIAIOSFODNN7EXAMPLEKEY"

func handleUserLookup(db *sql.DB, r *http.Request) {
	userID := r.FormValue("id")
	// Vulnerable: tainted input flows into dynamic SQL query
	query := fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", userID)
	_, _ = db.Query(query)

	// Vulnerable: OS command injection via shell
	_ = exec.Command("sh", "-c", "ls "+userID).Run()

	// Vulnerable: weak MD5 hash
	_ = md5.Sum([]byte(userID))

	// Vulnerable: disabled TLS verification
	_ = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
}
