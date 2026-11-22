package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

type ServiceIdentity struct {
	UserID   string
	TenantID string
	Role     string
	Email    string
}

type Client struct {
	httpClient     *http.Client
	internalSecret string
}

func NewClient(internalSecret string) *Client {
	return &Client{
		httpClient: &http.Client{
			Timeout: 25 * time.Second,
		},
		internalSecret: internalSecret,
	}
}

func (c *Client) SignRequest(req *http.Request, id ServiceIdentity) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("X-User-ID", id.UserID)
	req.Header.Set("X-Tenant-ID", id.TenantID)
	req.Header.Set("X-Tenant-Role", id.Role)
	req.Header.Set("X-User-Email", id.Email)
	req.Header.Set("X-Internal-Timestamp", ts)

	if c.internalSecret != "" {
		payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s", ts, req.Method, req.URL.Path, id.UserID, id.TenantID, id.Role)
		mac := hmac.New(sha256.New, []byte(c.internalSecret))
		mac.Write([]byte(payload))
		req.Header.Set("X-Internal-Signature", hex.EncodeToString(mac.Sum(nil)))
	}
}

func (c *Client) DoJSON(method, url string, id ServiceIdentity, body any, out any) (int, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.SignRequest(req, id)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		return resp.StatusCode, fmt.Errorf("downstream %s returned %d: %s", url, resp.StatusCode, string(respBytes))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// Forward proxies an incoming HTTP request directly to a downstream service with internal HMAC signing.
func (c *Client) Forward(w http.ResponseWriter, r *http.Request, targetURL string, id ServiceIdentity) {
	req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
	if err != nil {
		http.Error(w, `{"error":"failed to create upstream request"}`, http.StatusInternalServerError)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if accept := r.Header.Get("Accept"); accept != "" {
		req.Header.Set("Accept", accept)
	}
	c.SignRequest(req, id)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"upstream service unavailable: %s"}`, err.Error()), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for _, hdr := range []string{"Content-Type", "Content-Disposition", "Cache-Control"} {
		if v := resp.Header.Get(hdr); v != "" {
			w.Header().Set(hdr, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
