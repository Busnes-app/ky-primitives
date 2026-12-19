package password

import (
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"
)

// resetDummyHash forgets the memoised DummyHash so a test exercises a fresh mint whatever
// ran before it in this binary.
func resetDummyHash(t *testing.T) {
	t.Helper()
	dummyHashState.mu.Lock()
	defer dummyHashState.mu.Unlock()
	if dummyHashState.minting != nil {
		t.Fatal("a DummyHash mint is still running")
	}
	dummyHashState.hash = ""
}

// holdWholeBudget reserves the entire derivation budget until the returned release is called
// or the test ends, so every derivation started meanwhile waits maxWait and returns ErrBusy.
func holdWholeBudget(t *testing.T) (release func()) {
	t.Helper()
	acquired := make(chan struct{})
	held := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- withBudget(budgetKiB, budgetLanes, func() {
			close(acquired)
			<-held
		})
	}()
	var once sync.Once
	release = func() {
		once.Do(func() {
			close(held)
			if err := <-done; err != nil {
				t.Errorf("holder: withBudget: %v", err)
			}
		})
	}
	// A held budget left behind would make every later test in this binary fail.
	t.Cleanup(release)
	<-acquired
	return release
}

// The dummy hash must be indistinguishable in cost from a real stored hash, and must never
// let anyone in: same parameters as Hash, and no input verifies against it.
func TestDummyHashVerifiesFalseAtHashParameters(t *testing.T) {
	resetDummyHash(t)
	encoded, err := DummyHash()
	if err != nil {
		t.Fatalf("DummyHash: %v", err)
	}

	got, _, _, err := parse(encoded)
	if err != nil {
		t.Fatalf("parse(DummyHash()): %v", err)
	}
	real, err := Hash("a real password")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	want, _, _, err := parse(real)
	if err != nil {
		t.Fatalf("parse(Hash()): %v", err)
	}
	if got != want || got != DefaultParams() {
		t.Fatalf("DummyHash uses %+v; Hash uses %+v and DefaultParams() is %+v", got, want, DefaultParams())
	}
	if stale, _ := NeedsRehash(encoded); stale {
		t.Fatal("NeedsRehash reports the dummy hash as stale")
	}

	for _, input := range []string{
		"",
		"a real password",
		dummyPlaintext, // DummyVerify's fixed plaintext must not open DummyHash
		"password",
		encoded,
		rand.Text(),
	} {
		ok, err := Verify(input, encoded)
		if err != nil {
			t.Fatalf("Verify(%q, DummyHash()): %v", input, err)
		}
		if ok {
			t.Fatalf("Verify(%q, DummyHash()) = true; the dummy hash must verify false for every input", input)
		}
	}

	again, err := DummyHash()
	if err != nil {
		t.Fatalf("second DummyHash: %v", err)
	}
	if again != encoded {
		t.Fatal("DummyHash changed between calls: minted twice instead of kept")
	}
}

// A mint the budget sheds is reported as ErrBusy, not swallowed, and not kept: once the
// budget frees up, the next call mints and succeeds.
func TestDummyHashReturnsErrBusyWhenTheBudgetIsFull(t *testing.T) {
	release := holdWholeBudget(t)
	resetDummyHash(t)

	h, err := DummyHash()
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("DummyHash with the budget full = %q, %v; want ErrBusy", h, err)
	}
	if h != "" {
		t.Fatalf("DummyHash returned %q alongside ErrBusy", h)
	}
	dummyHashState.mu.Lock()
	kept := dummyHashState.hash
	dummyHashState.mu.Unlock()
	if kept != "" {
		t.Fatal("a shed mint was kept")
	}

	release()
	h, err = DummyHash()
	if err != nil || h == "" {
		t.Fatalf("DummyHash after the budget freed = %q, %v; a shed mint must not be cached", h, err)
	}
}

// Callers arriving during a mint share its outcome rather than each queueing a mint of their
// own behind a full budget. Serialised, n callers would take n x maxWait to all hear ErrBusy.
func TestConcurrentDummyHashCallsShareOneMint(t *testing.T) {
	const n = 8

	t.Run("shed", func(t *testing.T) {
		holdWholeBudget(t)
		resetDummyHash(t)
		start := time.Now()
		errs := make(chan error, n)
		for range n {
			go func() {
				_, err := DummyHash()
				errs <- err
			}()
		}
		for range n {
			if err := <-errs; !errors.Is(err, ErrBusy) {
				t.Errorf("DummyHash with the budget full: %v; want ErrBusy", err)
			}
		}
		if elapsed := time.Since(start); elapsed >= 3*maxWait {
			t.Fatalf("%d concurrent shed calls took %v; they queued separate mints (maxWait is %v)", n, elapsed, maxWait)
		}
	})

	t.Run("minted", func(t *testing.T) {
		resetDummyHash(t)
		hashes := make(chan string, n)
		for range n {
			go func() {
				h, err := DummyHash()
				if err != nil {
					t.Errorf("DummyHash: %v", err)
				}
				hashes <- h
			}()
		}
		first := <-hashes
		for range n - 1 {
			if h := <-hashes; h != first {
				t.Fatal("concurrent DummyHash calls returned different hashes")
			}
		}
	})
}
