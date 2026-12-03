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

type DohClient struct {
	Doh *doh.DoH
}

func Start(provider ...int) *DohClient {
	return &DohClient{
		Doh: doh.Use(provider...),
	}
}

// QueryAuthority makes DNS over HTTPS request. It returns the answers
// plus the minimum TTL across them, in seconds.
func (d *DohClient) QueryAuthority(ctx context.Context, address string, questionQueryType dohDns.Type) ([]string, int, error) {
	dohResp, err := d.Doh.Query(ctx, dohDns.Domain(address), questionQueryType)
	if err != nil {
		// retry failed lookup after a short delay
		select {
		case <-time.After(retryDelay):
		case <-ctx.Done():
			return []string{}, 0, ctx.Err()
		}
		dohResp, err = d.Doh.Query(ctx, dohDns.Domain(address), questionQueryType)
		if err != nil {
			return []string{}, 0, err
		}
	}
	if dohResp == nil {
		return []string{}, 0, nil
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
		return queryResp, 0, nil
	}
	return queryResp, minTTL, nil
}
