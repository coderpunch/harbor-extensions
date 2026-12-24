// SPDX-License-Identifier: Apache-2.0

package cptransfer

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/goharbor/harbor/src/jobservice/job"
	"github.com/goharbor/harbor/src/jobservice/period"
	"github.com/goharbor/harbor/src/pkg/cpmodels"
	"github.com/goharbor/harbor/src/pkg/cpsftp"
)

const JobName = "CP_TRANSFER"

var _ job.Interface = (*Job)(nil)

// Job runs one approved transfer at a time per Redis backend. Do not replay a
// partially completed remote write automatically after a transport error.
type Job struct{}

func (*Job) MaxFails() uint    { return 1 }
func (*Job) MaxCurrency() uint { return 1 }
func (*Job) ShouldRetry() bool { return false }

func resolve(params job.Parameters, execution bool) (profile, error) {
	n := 2
	if raw, ok := params[period.PeriodicExecutionMark]; ok && execution {
		epoch, _ := raw.(string)
		if ts, err := strconv.ParseInt(epoch, 10, 64); err != nil || ts <= 0 {
			return profile{}, ErrChanged
		}
		n++
	}
	name, _ := params["profile"].(string)
	fingerprint, _ := params["fingerprint"].(string)
	if len(params) != n || !validName.MatchString(name) || len(fingerprint) != 64 {
		return profile{}, ErrChanged
	}
	p, err := lookup(name)
	if err != nil {
		return profile{}, err
	}
	if fingerprint != p.fingerprint() {
		return profile{}, ErrChanged
	}
	return p, nil
}

func (*Job) Validate(params job.Parameters) error {
	_, err := resolve(params, false)
	return err
}

func (*Job) Run(j job.Context, params job.Parameters) error {
	p, err := resolve(params, true)
	if err != nil {
		return err
	}
	return runUntilStopped(j, time.Second, func(ctx context.Context) error {
		switch p.Kind {
		case "sftp":
			return cpsftp.Run(ctx, p.Config)
		case "model-sync":
			return cpmodels.Run(ctx, p.Config)
		default:
			return errConfig
		}
	})
}

// Jobservice records Stopped before delivering the command. Its runner checks
// that status on a nil return and would otherwise record a transfer failure.
func runUntilStopped(j job.Context, poll time.Duration, run func(context.Context) error) error {
	if cmd, ok := j.OPCommand(); ok && cmd.IsStop() {
		return nil
	}
	ctx, cancel := context.WithCancel(j.SystemContext())
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(poll)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if cmd, ok := j.OPCommand(); ok && cmd.IsStop() {
					close(stopped)
					cancel()
					return
				}
			}
		}
	}()
	err := run(ctx)
	cancel()
	<-done
	select {
	case <-stopped:
		return nil
	default:
	}
	if err != nil {
		// Errors from remote transports can contain private URLs or paths.
		return errors.New("transfer failed")
	}
	return nil
}
