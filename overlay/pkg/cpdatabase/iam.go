// SPDX-License-Identifier: Apache-2.0

// Package cpdatabase contains the optional Coderpunch PostgreSQL integrations.
package cpdatabase

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// OpenIAM returns nil when the caller should use Harbor's original password
// connection. A configuration or signing failure must never select that path.
func OpenIAM(host, port, user, database, sslMode string) (*sql.DB, error) {
	enabled, present := os.LookupEnv("HARBOR_RDS_IAM")
	if !present || enabled == "false" {
		return nil, nil
	}
	if enabled != "true" {
		return nil, errors.New("HARBOR_RDS_IAM must be true or false")
	}
	conn, err := iamConfig(host, port, user, database, sslMode)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil || cfg.Region == "" || cfg.Credentials == nil {
		return nil, errors.New("RDS IAM requires an AWS region and credentials provider")
	}
	return stdlib.OpenDB(*conn, stdlib.OptionBeforeConnect(signConnection(cfg.Region, cfg.Credentials))), nil
}

var hostName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$`)

func iamConfig(host, port, user, database, sslMode string) (*pgx.ConnConfig, error) {
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || !hostName.MatchString(host) || net.ParseIP(host) != nil ||
		user == "" || database == "" || sslMode != "verify-full" {
		return nil, errors.New("RDS IAM requires one DNS endpoint, valid port, user, database and sslmode=verify-full")
	}
	// No password or IAM credential may enter the URL, ORM, or migrator config.
	u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(host, port), User: url.User(user),
		Path: "/" + database, RawQuery: "sslmode=verify-full&timezone=UTC"}
	c, err := pgx.ParseConfig(u.String())
	if err != nil || c.Host != host || c.Port != uint16(n) || c.User != user || c.Database != database ||
		c.TLSConfig == nil || c.TLSConfig.InsecureSkipVerify || c.TLSConfig.ServerName != host ||
		len(c.Fallbacks) != 0 {
		return nil, errors.New("RDS IAM could not initialize a verified PostgreSQL connection")
	}
	c.Password = "" // discard pgpass or PGPASSWORD
	return c, nil
}

// pgx invokes this callback on a fresh config copy for every physical
// connection, including connections opened after an old token has expired.
func signConnection(region string, provider aws.CredentialsProvider) func(context.Context, *pgx.ConnConfig) error {
	return func(ctx context.Context, c *pgx.ConnConfig) error {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		endpoint := net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port)))
		token, err := auth.BuildAuthToken(ctx, endpoint, region, c.User, provider)
		if err != nil {
			return errors.New("RDS IAM credential signing failed")
		}
		c.Password = token
		return nil
	}
}
