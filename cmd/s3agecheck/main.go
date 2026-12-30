// Command s3agecheck asks one S3 bucket whether it refuses an upload whose signature is 20
// minutes old. Products bound how late a delayed upload can still arrive by that refusal, so it
// has to be checked once per provider. See docs/S3.md, "Checking a provider's signature age".
//
//	KY_S3_ENDPOINT=https://… KY_S3_BUCKET=… KY_S3_REGION=… KY_S3_ACCESS_KEY=… KY_S3_SECRET_KEY=… \
//	  s3agecheck <prefix>/
//
// It writes at most two small objects below <prefix>/s3agecheck-<random>/ and removes them again.
// Exit code 0: refused. 1: accepted. 2: no answer (configuration, network, clock, clean-up).
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/s3"
)

const (
	signedAgo = 20 * time.Minute // S3 documents a limit of 15 minutes
	maxSkew   = time.Minute      // keeps the real age of the signature well past that limit
)

var errAccepted = errors.New("the provider ACCEPTED an upload signed 20 minutes ago")

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: s3agecheck <prefix>/ (bucket and credentials in KY_S3_*, see docs/S3.md)")
		os.Exit(2)
	}
	cfg := s3.Config{Endpoint: os.Getenv("KY_S3_ENDPOINT"), Bucket: os.Getenv("KY_S3_BUCKET"), Region: os.Getenv("KY_S3_REGION"),
		AccessKey: os.Getenv("KY_S3_ACCESS_KEY"), SecretKey: os.Getenv("KY_S3_SECRET_KEY")}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	err := check(ctx, cfg, os.Args[1], time.Now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "s3agecheck:", err)
	}
	os.Exit(exitCode(err))
}

func exitCode(err error) int {
	switch {
	case err == nil:
		fmt.Println("s3agecheck: refused: the provider answered 403 to an upload signed 20 minutes ago and stored nothing; the same upload signed now was accepted.")
		return 0
	case errors.Is(err, errAccepted):
		return 1
	}
	return 2
}

// check returns nil only when the old signature alone explains the refusal: the same key takes
// an upload signed now, and this machine's clock agrees with the provider's.
func check(ctx context.Context, cfg s3.Config, prefix string, now func() time.Time) (err error) {
	if len(prefix) < 2 || !strings.HasSuffix(prefix, "/") || strings.HasPrefix(prefix, "/") {
		return errors.New("the prefix must name a folder and end with a slash")
	}
	current, err := s3.NewWithClock(cfg, now)
	if err != nil {
		return errors.New("incomplete configuration: KY_S3_ENDPOINT (https), KY_S3_BUCKET, KY_S3_ACCESS_KEY and KY_S3_SECRET_KEY are required")
	}
	old, err := s3.NewWithClock(cfg, func() time.Time { return now().Add(-signedAgo) })
	if err != nil {
		return err
	}
	folder := prefix + "s3agecheck-" + strings.ToLower(rand.Text()) + "/"
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if e := current.DeletePrefix(cleanup, folder); e != nil {
			err = errors.Join(err, fmt.Errorf("could not remove everything below %s: %w", folder, e))
		}
	}()
	put := func(c *s3.Client, name string) error {
		_, err := c.Put(ctx, folder+name, strings.NewReader("s3agecheck"), 10)
		return err
	}

	if err := put(current, "clock"); err != nil {
		return fmt.Errorf("no answer: an upload signed now failed: %w", err)
	}
	stored, err := current.Head(ctx, folder+"clock", "")
	if err != nil {
		return fmt.Errorf("no answer: %w", err)
	}
	if skew := now().Sub(stored.LastModified); stored.LastModified.IsZero() || skew.Abs() > maxSkew {
		return errors.New("no answer: this machine's clock and the provider's differ by more than a minute, or the provider sent no time")
	}

	var refused *s3.Error
	if err := put(old, "late"); err == nil {
		return errAccepted
	} else if !errors.As(err, &refused) || refused.StatusCode != http.StatusForbidden {
		return fmt.Errorf("no answer: the old upload failed for another reason: %w", err)
	}
	if _, err := current.Head(ctx, folder+"late", ""); err == nil {
		return fmt.Errorf("%w: it answered 403 but stored the object", errAccepted)
	} else if !errors.Is(err, s3.ErrNotFound) {
		return fmt.Errorf("no answer: %w", err)
	}
	if err := put(current, "late"); err != nil {
		return fmt.Errorf("no answer: the same upload signed now failed too: %w", err)
	}
	return nil
}
