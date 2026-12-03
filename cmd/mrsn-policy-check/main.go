package main

import (
	"encoding/json"
	"bytes"
	"io"
	"fmt"
	"os"

	"github.com/wmqfl861/MRSN861/internal/policy"
)

func fail(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...); os.Exit(2) }
func readJSON(path string, v any) {
	b, err := os.ReadFile(path); if err != nil { fail("read %s: %v", path, err) }
	if err = json.Unmarshal(b, v); err != nil { fail("parse %s: %v", path, err) }
}
func main() {
	if len(os.Args) < 3 { fail("usage: mrsn-policy-check validate <policy.json> | eval <policy.json> <context.json> <destination.json>") }
	var p policy.Policy; readJSON(os.Args[2], &p)
	compiled, err := policy.Compile(p); if err != nil { fail("invalid policy: %v", err) }
	switch os.Args[1] {
	case "validate":
		fmt.Println("policy valid")
	case "eval":
		if len(os.Args) != 5 { fail("eval requires context.json and destination.json") }
		var c policy.Context; var d policy.Destination
		readJSON(os.Args[3], &c); readJSON(os.Args[4], &d)
		decision, err := compiled.Evaluate(c, d); if err != nil { fail("evaluation failed: %v", err) }
		enc := json.NewEncoder(os.Stdout); enc.SetIndent("", "  ")
		if err = enc.Encode(decision); err != nil { fail("encode result: %v", err) }
	default:
		fail("unknown command %q", os.Args[1])
	}
}
