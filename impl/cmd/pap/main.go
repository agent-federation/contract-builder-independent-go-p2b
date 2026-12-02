package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"pap-verifier/internal/identity"
	"pap-verifier/internal/jcs"
	"pap-verifier/internal/pkg"
	"pap-verifier/internal/verify"
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pap verify PACKAGE ...")
		os.Exit(64)
	}
	if args[0] == "--version" {
		printVersion()
		return
	}
	if args[0] == "--help" {
		printHelp()
		return
	}
	if args[0] == "--print-identity" {
		printIdentity()
		return
	}
	if args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "pap: pap.cli.usage: unknown command")
		os.Exit(64)
	}
	runVerify(args[1:])
}

func printVersion() {
	fmt.Printf("pap %s\n", identity.CheckerVersion)
	fmt.Println("papVersion support: 0.1")
	fmt.Println("reportVersion support: 0.1")
	fmt.Printf("implementationDigest: %s\n", identity.ImplementationDigest)
	os.Exit(0)
}

func printIdentity() {
	fmt.Printf("verifier.id: %s\n", identity.CheckerID)
	fmt.Printf("verifier.version: %s\n", identity.CheckerVersion)
	fmt.Printf("implementationDigest: %s\n", identity.ImplementationDigest)
	fmt.Printf("checkerIdentity: %s\n", identity.CheckerIdentity)
	os.Exit(0)
}

func printHelp() {
	fmt.Println("pap verify PACKAGE [--trust-policy FILE] [--format text|json] [--now RFC3339]")
	os.Exit(0)
}

type verifyOpts struct {
	trustPolicy string
	format      string
	now         string
}

func runVerify(args []string) {
	// manual parse to support -- and flags
	opts := verifyOpts{format: "json"}
	var positional []string
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "--") {
			key := a
			val := ""
			if idx := strings.Index(a, "="); idx >= 0 {
				key = a[:idx]
				val = a[idx+1:]
			} else {
				if i+1 >= len(args) {
					usageErr("missing value")
					return
				}
				i++
				val = args[i]
			}
			switch key {
			case "--trust-policy":
				opts.trustPolicy = val
			case "--format":
				opts.format = val
			case "--now":
				opts.now = val
			default:
				usageErr("unknown option " + key)
				return
			}
		} else {
			positional = append(positional, a)
		}
		i++
	}
	if len(positional) != 1 {
		usageErr("expected PACKAGE")
		return
	}
	pkgPath := positional[0]

	// validate format
	if opts.format != "text" && opts.format != "json" {
		usageErr("invalid format")
		return
	}

	// now parse
	nowStr := opts.now
	if nowStr == "" {
		// use current UTC
		nowStr = timeNowUTC()
	} else {
		n, err := parseNow(nowStr)
		if err != nil {
			usageErr("bad now")
			return
		}
		nowStr = n
	}

	// load package
	p, err := pkg.Load(pkgPath)
	if err != nil {
		// missing package?
		fmt.Fprintf(os.Stderr, "pap: pap.package.not-found: %v\n", err)
		os.Exit(74)
	}

	// run verification
	report, exitCode := verify.VerifyPackage(p, verify.Opts{TrustPolicy: opts.trustPolicy, Format: opts.format, Now: opts.now}, nowStr)
	// output
	if opts.format == "json" {
		canon := jcs.Marshal(report)
		os.Stdout.Write(canon)
		os.Stdout.WriteString("\n")
	} else {
		// text minimal
		fmt.Printf("VERDICT: %s\n", report["verdict"])
	}
	os.Exit(exitCode)
}

func usageErr(msg string) {
	fmt.Fprintf(os.Stderr, "pap: pap.cli.usage: %s\n", msg)
	os.Exit(64)
}

func parseNow(s string) (string, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return "", err
	}
	return t.UTC().Format(time.RFC3339Nano), nil
}

func timeNowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}
