package httpsource

import (
	"context"
	"errors"
	"net/http"
)

// Observation is the response status, when available, and whether the
// exchange reached a deadline. No body, request URL or credential travels here.
type Observation struct {
	Status  int
	Timeout bool
}

func (o *Observation) observe(resp *http.Response, err error) {
	if o == nil {
		return
	}
	// Each exchange supersedes the previous bootstrap step, including
	// when the new exchange received no reply.
	*o = Observation{}
	if resp != nil {
		o.Status = resp.StatusCode
	}
	if errors.Is(err, context.DeadlineExceeded) {
		o.Timeout = true
	}
}
