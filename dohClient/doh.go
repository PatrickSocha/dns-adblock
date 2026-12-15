package dohClient

import (
	"context"
	"dns-adblock/models"
	"log"
	"time"

	"github.com/likexian/doh-go"
	dohDns "github.com/likexian/doh-go/dns"
)

// retryDelay is how long to wait before retrying a failed lookup.
const retryDelay = 250 * time.Millisecond

// attemptTimeout bounds a single upstream lookup, so both attempts fit
// inside the request ctx budget instead of the first eating it all.
const attemptTimeout = 2 * time.Second

type DohClient struct {
	Doh *doh.DoH
}

func Start(provider ...int) *DohClient {
	return &DohClient{
		Doh: doh.Use(provider...),
	}
}

// queryOnce performs one upstream lookup bounded by attemptTimeout.
// A non-zero upstream Rcode (e.g. NXDOMAIN) is a valid response, not an
// error, so it is returned as (answers, ttl, rcode, nil).
func (d *DohClient) queryOnce(ctx context.Context, address string, questionQueryType dohDns.Type) ([]string, int, int, error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()

	dohResp, err := d.Doh.Query(ctx, dohDns.Domain(address), questionQueryType)
	if err != nil {
		return nil, 0, 0, err
	}
	if dohResp == nil {
		return []string{}, 0, 0, nil
	}
	if dohResp.Status != 0 {
		return []string{}, 0, dohResp.Status, nil
	}

	queryResp := []string{}
	minTTL := -1
	for _, answer := range dohResp.Answer {
		// DNS provider can sometimes return multiple types, only return the one we want
		// e.g: ipv6.googlg.com returns type 5 (CNAME) and 28 (AAAA) which would break AAAA response
		responseQueryType, err := models.QueryToDoHType(uint16(answer.Type))
		if err != nil {
			log.Printf("error finding doh query type response for type %d with error %s", answer.Type, err)
			continue
		}
		if responseQueryType != questionQueryType {
			continue
		}

		if answer.TTL < minTTL || minTTL == -1 {
			minTTL = int(answer.TTL)
		}
		queryResp = append(queryResp, answer.Data)
	}

	if len(queryResp) == 0 || minTTL == -1 {
		return queryResp, 0, 0, nil
	}
	return queryResp, minTTL, 0, nil
}

// QueryAuthority makes DNS over HTTPS request. It returns the answers
// plus the minimum TTL across them, in seconds, and the upstream Rcode
// (0 on success; non-zero means NXDOMAIN or another valid no-answer
// Rcode the caller should relay to the client).
func (d *DohClient) QueryAuthority(ctx context.Context, address string, questionQueryType dohDns.Type) ([]string, int, int, error) {
	resp, ttl, rcode, err := d.queryOnce(ctx, address, questionQueryType)
	if err != nil {
		// retry failed lookup after a short delay
		select {
		case <-time.After(retryDelay):
		case <-ctx.Done():
			return []string{}, 0, 0, ctx.Err()
		}
		resp, ttl, rcode, err = d.queryOnce(ctx, address, questionQueryType)
		if err != nil {
			return []string{}, 0, 0, err
		}
	}
	return resp, ttl, rcode, nil
}
