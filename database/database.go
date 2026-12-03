package database

import (
	"errors"
	"strings"
	"sync"
	"time"

	"dns-adblock/models"
	"dns-adblock/stats"

	"github.com/likexian/doh-go/dns"
)

var (
	ErrNotFound = errors.New("not found")
)

type Database struct {
	TTL               time.Duration
	database          map[string]*models.Record
	dbMux             *sync.RWMutex
	blockMux          *sync.RWMutex
	blockListDatabase map[string]interface{}
	// wildcardBlockList holds the suffixes of wildcard entries, e.g.
	// "*.example.com" is stored as "example.com" and blocks it and all subdomains.
	wildcardBlockList map[string]interface{}

	Config     *models.Config
	configPath string

	// Blocked records blocked lookups for the admin page, if set.
	Blocked *stats.Blocked
}

func Start(ttl time.Duration) *Database {
	db := &Database{
		TTL:               ttl,
		dbMux:             &sync.RWMutex{},
		blockMux:          &sync.RWMutex{},
		database:          map[string]*models.Record{},
		blockListDatabase: map[string]interface{}{},
		wildcardBlockList: map[string]interface{}{},
	}

	return db
}

func (db *Database) GetRecord(address string, queryType dns.Type) (*models.Record, error) {
	// Check custom hosts file for host:ip mapping file
	// e.g: archive.is blocks CloudFlare DNS, so we add
	// a manual mapping to get around that.
	if ip, ok := db.Config.Hosts[address]; ok {
		return &models.Record{A: []string{ip}}, nil
	}

	// Check if in block list
	if db.isBlocked(address) {
		if db.Blocked != nil {
			db.Blocked.Record(address, time.Now())
		}
		return &models.Record{
			A:     []string{"127.0.0.1"},
			AAAA:  []string{"::1"},
			NS:    []string{"localhost"},
			MX:    []string{"localhost"},
			SRV:   []string{"_http._tcp.local."},
			CNAME: "localhost",
		}, nil
	}

	// Now we can safely lock the database for record checking
	db.dbMux.RLock()
	record, ok := db.database[address]
	db.dbMux.RUnlock() // Immediately unlock the read.
	if ok {
		// Expired record, delete and return not found
		if time.Now().After(record.ExpiresAt) {
			db.dbMux.Lock() // Now acquire the write lock
			delete(db.database, address)
			db.dbMux.Unlock() // Unlock the write lock after deleting
			return nil, ErrNotFound
		}

		if hasQueryType(record, queryType) {
			return record, nil
		}
	}

	return nil, ErrNotFound
}

func (db *Database) isBlocked(address string) bool {
	db.blockMux.RLock()
	defer db.blockMux.RUnlock()

	// Whitelisted domains take priority over all block list entries
	if db.Config != nil {
		if _, ok := db.Config.WhitelistDomains[address]; ok {
			return false
		}
	}

	if _, blocked := db.blockListDatabase[address]; blocked {
		return true
	}

	// Walk up the domain checking for a wildcard match, e.g. "a.example.com"
	// checks "a.example.com" then "example.com". A wildcard entry blocks the
	// domain itself as well as its subdomains.
	for domain := address; ; {
		if _, blocked := db.wildcardBlockList[domain]; blocked {
			return true
		}
		i := strings.IndexByte(domain, '.')
		if i < 0 {
			return false
		}
		domain = domain[i+1:]
	}
}

func hasQueryType(r *models.Record, queryType dns.Type) bool {
	if r == nil {
		return false
	}

	switch queryType {
	case dns.TypeA:
		return len(r.A) > 0
	case dns.TypeAAAA:
		return len(r.AAAA) > 0
	case dns.TypeNS:
		return len(r.NS) > 0
	case dns.TypeMX:
		return len(r.MX) > 0
	case dns.TypeTXT:
		return len(r.TXT) > 0
	case dns.TypeSOA:
		return r.SOA != ""
	case dns.TypePTR:
		return len(r.PTR) > 0
	case models.TypeSRV:
		return len(r.SRV) > 0
	case models.TypeKX:
		return len(r.KX) > 0
	case models.TypeSVCB:
		return len(r.SVCB) > 0
	case models.TypeHTTPS:
		return len(r.HTTPS) > 0
	case dns.TypeCNAME:
		return r.CNAME != ""
	default:
		return false
	}
}

// AddRecord stores the answers for the address. ttlSeconds is the DNS TTL
// from the upstream response; 0 falls back to db.TTL.
func (db *Database) AddRecord(now time.Time, address string, queryType dns.Type, recordValue []string, ttlSeconds int) (*models.Record, error) {
	db.dbMux.Lock()
	defer db.dbMux.Unlock()
	record, ok := db.database[address]
	if !ok {
		// We create a new record to be populated
		record = &models.Record{TypeExpiry: map[dns.Type]time.Time{}}
	}
	if record.TypeExpiry == nil {
		record.TypeExpiry = map[dns.Type]time.Time{}
	}

	switch queryType {
	case dns.TypeA:
		record.A = recordValue
	case dns.TypeAAAA:
		record.AAAA = recordValue
	case dns.TypeNS:
		record.NS = recordValue
	case dns.TypeMX:
		record.MX = recordValue
	case dns.TypeTXT:
		record.TXT = recordValue
	case dns.TypeSOA:
		if len(recordValue) == 1 {
			record.SOA = recordValue[0]
		}
	case dns.TypePTR:
		record.PTR = recordValue
	case models.TypeSRV:
		record.SRV = recordValue
	case models.TypeKX:
		record.KX = recordValue
	case models.TypeSVCB:
		record.SVCB = recordValue
	case models.TypeHTTPS:
		record.HTTPS = recordValue
	case dns.TypeCNAME:
		if len(recordValue) == 1 {
			record.CNAME = recordValue[0]
		}
	default:
		return nil, errors.New("could not update value for query type")
	}

	ttl := db.TTL
	if ttlSeconds > 0 {
		ttl = time.Duration(ttlSeconds) * time.Second
	}
	// Per-type expiry from the upstream DNS TTL, used to serve the
	// remaining TTL back to clients.
	typeExpiry := now.Add(ttl)
	record.TypeExpiry[queryType] = typeExpiry

	// Keep the whole record until every cached type has expired.
	if record.ExpiresAt.Before(typeExpiry) {
		record.ExpiresAt = typeExpiry
	}

	db.database[address] = record

	return record, nil
}

// IsBlocked reports whether the address is on the block list and not
// whitelisted. It is safe to call concurrently.
func (db *Database) IsBlocked(address string) bool {
	return db.isBlocked(address)
}
