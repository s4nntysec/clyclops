package openaev

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sync"
	"time"
)

const (
	pathContract     = "/api/injector_contracts/%s"
	maxContracts     = 200
	contractCacheTTL = 5 * time.Minute
)

// Contract is a summary of an OpenAEV injector contract: a vetted, fixed
// simulation that CyclOps can ask OpenAEV to run. CyclOps never sees or edits
// the commands inside it.
type Contract struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	Platforms    []string `json:"platforms"`
	InjectorType string   `json:"injector_type"`
	// Executable is true for implant contracts (they run on an agent).
	Executable bool `json:"executable"`
}

type contractCache struct {
	mu   sync.Mutex
	at   time.Time
	data []Contract
}

// ContractExists reports whether OpenAEV knows the injector contract id.
func (c *Client) ContractExists(ctx context.Context, id string) (bool, error) {
	if c.baseErr != nil {
		return false, c.baseErr
	}
	resp, err := c.read.R().SetContext(ctx).Get(fmt.Sprintf(pathContract, url.PathEscape(id)))
	if err != nil {
		return false, checkResp("openaev.ContractExists", resp, err)
	}
	if resp.StatusCode() == 404 {
		return false, nil
	}
	if err := checkResp("openaev.ContractExists", resp, nil); err != nil {
		return false, err
	}
	return true, nil
}

// ListContracts returns up to 200 contracts with their labels, cached for a
// few minutes (listing needs one request per contract).
func (c *Client) ListContracts(ctx context.Context) ([]Contract, error) {
	c.cc.mu.Lock()
	defer c.cc.mu.Unlock()
	if c.cc.data != nil && time.Since(c.cc.at) < contractCacheTTL {
		return append([]Contract{}, c.cc.data...), nil
	}
	ids, err := c.ListInjects(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Contract, 0, len(ids))
	for _, row := range ids {
		if len(out) >= maxContracts {
			break
		}
		id, _ := row["injector_contract_id"].(string)
		if id == "" {
			continue
		}
		resp, err := c.read.R().SetContext(ctx).Get(fmt.Sprintf(pathContract, url.PathEscape(id)))
		if err := checkResp("openaev.ListContracts", resp, err); err != nil {
			return nil, err
		}
		var j struct {
			Labels    map[string]string `json:"injector_contract_labels"`
			Platforms []string          `json:"injector_contract_platforms"`
			Type      string            `json:"injector_contract_injector_type"`
			Payload   json.RawMessage   `json:"injector_contract_payload"`
		}
		if err := json.Unmarshal(resp.Body(), &j); err != nil {
			return nil, fmt.Errorf("openaev.ListContracts: decode: %w", err)
		}
		label := j.Labels["en"]
		if label == "" {
			for _, v := range j.Labels {
				label = v
				break
			}
		}
		out = append(out, Contract{ID: id, Label: label, Platforms: j.Platforms, InjectorType: j.Type,
			Executable: j.Type == "openaev_implant" && len(j.Payload) > 0 && string(j.Payload) != "null"})
	}
	c.cc.data, c.cc.at = out, time.Now()
	return append([]Contract{}, out...), nil
}
