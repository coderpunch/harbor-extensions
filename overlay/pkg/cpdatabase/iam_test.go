// SPDX-License-Identifier: Apache-2.0

package cpdatabase

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func TestIAMControls(t *testing.T) {
	t.Setenv("HARBOR_RDS_IAM", "false")
	db, err := OpenIAM("", "", "", "", "disable")
	if err != nil || db != nil {
		t.Fatal("disabled integration intercepted legacy connections")
	}
	t.Setenv("HARBOR_RDS_IAM", "typo")
	if _, err := OpenIAM("db.example.org", "5432", "user", "registry", "verify-full"); err == nil {
		t.Fatal("invalid switch accepted")
	}
	t.Setenv("HARBOR_RDS_IAM", "true")
	for _, tc := range []struct{ host, port, mode string }{
		{"db.example.org", "5432", "disable"},
		{"db.example.org", "5432", "require"},
		{"db.example.org", "5432", "verify-ca"},
		{"db.example.org,other.example.org", "5432", "verify-full"},
		{"/tmp", "5432", "verify-full"},
		{"db.example.org", "0", "verify-full"},
		{"db.example.org", "70000", "verify-full"},
	} {
		if _, err := OpenIAM(tc.host, tc.port, "user", "registry", tc.mode); err == nil {
			t.Errorf("invalid connection accepted %+v", tc)
		}
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "test-access")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	db, err = OpenIAM("db.example.org", "5432", "user", "registry", "verify-full")
	if db == nil || err != nil {
		t.Fatalf("creating IAM pool: %v", err)
	}
	defer db.Close()
	if db.Stats().OpenConnections != 0 {
		t.Fatal("unexpected eager network connection")
	}
}

func TestIAMConnectionRotation(t *testing.T) {
	t.Setenv("PGPASSWORD", "unused")
	cfg, err := iamConfig("db.example.org", "5432", "harbor+reader", "registry", "verify-full")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password != "" || cfg.RuntimeParams["timezone"] != "UTC" || cfg.TLSConfig.ServerName != "db.example.org" || cfg.TLSConfig.InsecureSkipVerify {
		t.Fatal("wrong password, timezone or TLS policy")
	}
	key := "first"
	signer := signConnection("us-east-1", aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		if key == "" {
			return aws.Credentials{}, errors.New("sensitive provider detail")
		}
		return aws.Credentials{AccessKeyID: key, SecretAccessKey: "test-secret", SessionToken: "test-session"}, nil
	}))
	for _, id := range []string{"first", "second"} {
		key = id
		c := cfg.Copy()
		if err := signer(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse("https://" + c.Password)
		if err != nil {
			t.Fatal("invalid token encoding")
		}
		q := u.Query()
		if u.Host != "db.example.org:5432" || q.Get("DBUser") != "harbor+reader" || q.Get("Action") != "connect" ||
			!strings.HasPrefix(q.Get("X-Amz-Credential"), id+"/") || q.Get("X-Amz-Signature") == "" ||
			q.Get("X-Amz-Expires") != "900" || q.Get("X-Amz-Security-Token") != "test-session" {
			t.Fatal("wrong RDS signing parameters")
		}
	}
	key = ""
	if err := signer(t.Context(), cfg); err == nil || strings.Contains(err.Error(), "sensitive") || cfg.Password != "" {
		t.Fatal("failed credential lookup leaked or reused credentials")
	}
}
