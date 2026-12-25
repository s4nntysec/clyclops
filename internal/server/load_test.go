package server

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestHTTPLoad exercises the full HTTP stack (routing, JWT auth, bcrypt login,
// middleware, handlers) from many concurrent clients. It is a smoke test for
// data races and deadline failures, not a capacity benchmark; run with -race
// and -run TestHTTPLoad. No external services are touched.
func TestHTTPLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("load smoke test skipped in -short mode")
	}
	e := newEnv(t, nil)
	tokens := map[string]string{}
	roles := map[string]string{"op": RoleOperator, "rev": RoleReviewer, "adm": RoleAdmin}
	for u := range roles {
		tok, _ := e.login(t, u)
		tokens[u] = tok
	}
	users := []string{"op", "rev", "adm"}
	const workers = 24
	const iters = 25
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan string, workers*iters)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				user := users[(w+i)%len(users)]
				switch i % 5 {
				case 0:
					body := fmt.Sprintf(`{"username":"%s","password":"correct-horse-%s"}`, user, user)
					rec := e.do("POST", "/api/v1/auth/login", body, nil)
					if rec.Code != 200 {
						errs <- fmt.Sprintf("worker %d login: %d", w, rec.Code)
						continue
					}
					var out struct {
						Token string `json:"token"`
					}
					if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Token == "" {
						errs <- fmt.Sprintf("worker %d login decode: %v", w, err)
					}
				case 1:
					rec := e.do("GET", "/api/v1/auth/me", "", bearer(tokens[user]))
					if rec.Code != 200 {
						errs <- fmt.Sprintf("worker %d me: %d", w, rec.Code)
					}
				case 2:
					if user == "op" {
						user = "rev"
					}
					path := "/api/v1/review"
					rec := e.do("GET", path, "", bearer(tokens[user]))
					if rec.Code != 200 {
						errs <- fmt.Sprintf("worker %d review: %d", w, rec.Code)
					}
				case 3:
					rec := e.do("GET", "/api/v1/ping", "", map[string]string{
						"Authorization": "Bearer " + tokens[user],
						"Cookie":        CookieName + "=" + tokens[user],
					})
					if rec.Code != 200 {
						errs <- fmt.Sprintf("worker %d ping: %d", w, rec.Code)
					}
				default:
					// Missing credentials must stay cheap and always 401 under load.
					rec := e.do("GET", "/api/v1/auth/me", "", nil)
					if rec.Code != 401 {
						errs <- fmt.Sprintf("worker %d unauth: %d", w, rec.Code)
					}
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
	t.Logf("%d concurrent clients x %d iterations in %s", workers, iters, time.Since(start))
}
