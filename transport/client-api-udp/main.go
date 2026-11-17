package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"os"
	"time"
)

func exchange(ctx context.Context, args []string, input io.Reader) (result Response) {
	result = failure("internal")
	defer func() {
		if recover() != nil {
			result = failure("internal")
		}
	}()
	if len(args) != 1 || args[0] != "--stdio-json-v1" {
		return failure("invalid_request")
	}
	type inputResult struct {
		body []byte
		err  error
	}
	read := make(chan inputResult, 1)
	go func() {
		body, err := io.ReadAll(io.LimitReader(input, maxInput+1))
		read <- inputResult{body, err}
	}()
	var raw inputResult
	select {
	case <-ctx.Done():
		return failure(transportError(ctx, ctx.Err(), nil))
	case raw = <-read:
	}
	if raw.err != nil {
		return failure("invalid_request")
	}
	request, ok := decodeRequest(raw.body)
	if !ok {
		return failure("invalid_request")
	}
	prepared, code := prepare(request)
	if code != "none" {
		return failure(code)
	}
	return perform(ctx, prepared)
}

func main() {
	// Dependencies must never expose a URL, token, certificate, endpoint or
	// native error on stderr. No environment-controlled debug/keylog setup.
	_ = os.Stderr.Close()
	log.SetOutput(io.Discard)
	slog.SetDefault(quietLogger)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	response := exchange(ctx, os.Args[1:], os.Stdin)
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > maxOutput {
		encoded, _ = json.Marshal(failure("internal"))
	}
	encoded = append(encoded, '\n')
	// A valid fixed-error response is still a successful IPC exchange (exit 0).
	// A lost output pipe cannot be represented by a second JSON record.
	if _, err = os.Stdout.Write(encoded); err != nil {
		os.Exit(1)
	}
}
