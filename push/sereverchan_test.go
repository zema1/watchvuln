package push

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestResolveServerChanURL(t *testing.T) {
	validCases := []struct {
		name     string
		key      string
		expected string
	}{
		{
			name:     "ServerChan Max preserves mixed case",
			key:      "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx",
			expected: "https://12345.max.ft07.com/scx-12345-AbCdEfGhIjKlMnOpQrStUvWx.send",
		},
		{
			name:     "ServerChan Max trims surrounding whitespace",
			key:      "  \t scx-12345-AbCdEfGhIjKlMnOpQrStUvWx \n ",
			expected: "https://12345.max.ft07.com/scx-12345-AbCdEfGhIjKlMnOpQrStUvWx.send",
		},
		{
			name:     "ServerChan Max 1-digit uid",
			key:      "scx-1-TokenA",
			expected: "https://1.max.ft07.com/scx-1-TokenA.send",
		},
		{
			name:     "ServerChan Max 20-digit uid",
			key:      "scx-12345678901234567890-TokenZ",
			expected: "https://12345678901234567890.max.ft07.com/scx-12345678901234567890-TokenZ.send",
		},
		{
			name:     "ServerChan 3 valid key",
			key:      "sctp12345tAbCdEf",
			expected: "https://12345.push.ft07.com/send/sctp12345tAbCdEf.send",
		},
		{
			name:     "ServerChan 3 trims whitespace",
			key:      "  sctp12345tAbCdEf  ",
			expected: "https://12345.push.ft07.com/send/sctp12345tAbCdEf.send",
		},
		{
			name:     "ServerChan Turbo valid key",
			key:      "SCT12345TAbCdEf",
			expected: "https://sctapi.ftqq.com/SCT12345TAbCdEf.send",
		},
		{
			name:     "ServerChan Turbo trims whitespace",
			key:      "  SCT12345TAbCdEf\n",
			expected: "https://sctapi.ftqq.com/SCT12345TAbCdEf.send",
		},
		{
			name:     "Uppercase SCX prefix is case-sensitive and not treated as scx-",
			key:      "SCX-12345-AbCdEf",
			expected: "https://sctapi.ftqq.com/SCX-12345-AbCdEf.send",
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveServerChanURL(tc.key)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, got)
		})
	}

	invalidCases := []struct {
		name string
		key  string
	}{
		{name: "Max uid zero", key: "scx-0-abc"},
		{name: "Max uid leading zero", key: "scx-01-abc"},
		{name: "Max uid non-numeric", key: "scx-abc-def"},
		{name: "Max missing token after dash", key: "scx-1-"},
		{name: "Max missing second dash", key: "scx-1"},
		{name: "Max prefix only", key: "scx-"},
		{name: "Max uid too long (21 digits)", key: "scx-123456789012345678901-abc"},
		{name: "SC3 non-numeric uid", key: "sctpabc"},
		{name: "SC3 missing t separator", key: "sctp12345"},
		{name: "SC3 missing uid digits", key: "sctptabc"},
		{name: "SC3 prefix only", key: "sctp"},
		{name: "Empty key", key: ""},
		{name: "Whitespace only key", key: "   \t\n  "},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveServerChanURL(tc.key)
			require.Error(t, err)
			assert.Empty(t, got)
			trimmed := strings.TrimSpace(tc.key)
			if trimmed != "" {
				assert.NotContains(t, err.Error(), trimmed, "error message must not leak raw sendkey")
			}
			assert.NotContains(t, err.Error(), "sctapi.ftqq.com")
		})
	}
}

func TestServerChanPush_HTTPVerification(t *testing.T) {
	cases := []struct {
		name        string
		key         string
		expectedURL string
	}{
		{
			name:        "ServerChan Max",
			key:         "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx",
			expectedURL: "https://12345.max.ft07.com/scx-12345-AbCdEfGhIjKlMnOpQrStUvWx.send",
		},
		{
			name:        "ServerChan 3",
			key:         "sctp12345tAbCdEf",
			expectedURL: "https://12345.push.ft07.com/send/sctp12345tAbCdEf.send",
		},
		{
			name:        "ServerChan Turbo",
			key:         "SCT12345TAbCdEf",
			expectedURL: "https://sctapi.ftqq.com/SCT12345TAbCdEf.send",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				capturedMethod      string
				capturedContentType string
				capturedBody        map[string]string
				capturedTargetURL   string
				requestCount        int
			)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestCount++
				capturedMethod = r.Method
				capturedContentType = r.Header.Get("Content-Type")
				rawBody, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				capturedBody = nil
				require.NoError(t, json.Unmarshal(rawBody, &capturedBody))

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"pushid":"123"}}`))
			}))
			defer server.Close()

			serverURL, err := url.Parse(server.URL)
			require.NoError(t, err)

			pusher := NewServerChan(&ServerChanConfig{
				Type: TypeServerChan,
				Key:  tc.key,
			})
			sc, ok := pusher.(*ServerChan)
			require.True(t, ok)

			sc.client.SetCommonRetryCount(0)
			sc.client.GetClient().Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				capturedTargetURL = req.URL.String()
				cloned := req.Clone(req.Context())
				cloned.URL.Scheme = serverURL.Scheme
				cloned.URL.Host = serverURL.Host
				cloned.Host = serverURL.Host
				return http.DefaultTransport.RoundTrip(cloned)
			})

			// Verify PushMarkdown
			err = sc.PushMarkdown("CVE-2026-0001", "## High Risk Vuln")
			require.NoError(t, err)
			assert.Equal(t, 1, requestCount)
			assert.Equal(t, http.MethodPost, capturedMethod)
			assert.Equal(t, tc.expectedURL, capturedTargetURL)
			assert.Contains(t, capturedContentType, "application/json")
			assert.Equal(t, "CVE-2026-0001", capturedBody["title"])
			assert.Equal(t, "CVE-2026-0001", capturedBody["text"])
			assert.Equal(t, "## High Risk Vuln", capturedBody["desp"])

			// Verify PushText
			err = sc.PushText("WatchVuln 进程退出")
			require.NoError(t, err)
			assert.Equal(t, 2, requestCount)
			assert.Equal(t, http.MethodPost, capturedMethod)
			assert.Equal(t, tc.expectedURL, capturedTargetURL)
			assert.NotEmpty(t, capturedBody["title"])
			assert.Equal(t, capturedBody["title"], capturedBody["text"])
			assert.Equal(t, "WatchVuln 进程退出", capturedBody["desp"])
		})
	}
}

func TestServerChanPush_InvalidKeyNoRequestAndNoLeak(t *testing.T) {
	invalidKeys := []string{
		"scx-0-abc",
		"scx-abc-def",
		"scx-1-",
		"scx-1",
		"sctpabc",
		"",
	}

	for _, key := range invalidKeys {
		t.Run("key="+key, func(t *testing.T) {
			requestAttempted := false
			pusher := NewServerChan(&ServerChanConfig{
				Type: TypeServerChan,
				Key:  key,
			})
			sc, ok := pusher.(*ServerChan)
			require.True(t, ok)

			sc.client.SetCommonRetryCount(0)
			sc.client.GetClient().Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				requestAttempted = true
				return nil, errors.New("unexpected network call")
			})

			err := sc.PushMarkdown("title", "content")
			require.Error(t, err)
			assert.False(t, requestAttempted, "must not send any HTTP request for invalid key")
			if key != "" {
				assert.NotContains(t, err.Error(), key)
			}
			assert.NotContains(t, err.Error(), "sctapi.ftqq.com")

			err = sc.PushText("hello")
			require.Error(t, err)
			assert.False(t, requestAttempted, "must not send any HTTP request for invalid key")
			if key != "" {
				assert.NotContains(t, err.Error(), key)
			}
		})
	}
}

func TestServerChanPush_TransportErrorSanitizesKey(t *testing.T) {
	testKey := "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx"
	pusher := NewServerChan(&ServerChanConfig{
		Type: TypeServerChan,
		Key:  testKey,
	})
	sc, ok := pusher.(*ServerChan)
	require.True(t, ok)

	sc.client.SetCommonRetryCount(0)
	sc.client.GetClient().Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return nil, &url.Error{
			Op:  "Post",
			URL: req.URL.String(),
			Err: errors.New("dial tcp: connection refused"),
		}
	})

	err := sc.PushMarkdown("title", "content")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), testKey, "transport error must not leak raw sendkey")
	assert.Contains(t, err.Error(), "connection refused")
}

func TestServerChanPush_APIErrorHandling(t *testing.T) {
	testKey := "scx-12345-AbCdEfGhIjKlMnOpQrStUvWx"

	t.Run("non-2xx status code", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":401,"message":"invalid key"}`))
		}))
		defer server.Close()
		serverURL, err := url.Parse(server.URL)
		require.NoError(t, err)

		sc := NewServerChan(&ServerChanConfig{Key: testKey}).(*ServerChan)
		sc.client.SetCommonRetryCount(0)
		sc.client.GetClient().Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			cloned.URL.Scheme = serverURL.Scheme
			cloned.URL.Host = serverURL.Host
			cloned.Host = serverURL.Host
			return http.DefaultTransport.RoundTrip(cloned)
		})

		err = sc.PushMarkdown("title", "content")
		require.Error(t, err)
		assert.NotContains(t, err.Error(), testKey)
	})

	t.Run("non-zero json code on 200", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":40001,"message":"bad sendkey"}`))
		}))
		defer server.Close()
		serverURL, err := url.Parse(server.URL)
		require.NoError(t, err)

		sc := NewServerChan(&ServerChanConfig{Key: testKey}).(*ServerChan)
		sc.client.SetCommonRetryCount(0)
		sc.client.GetClient().Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			cloned.URL.Scheme = serverURL.Scheme
			cloned.URL.Host = serverURL.Host
			cloned.Host = serverURL.Host
			return http.DefaultTransport.RoundTrip(cloned)
		})

		err = sc.PushMarkdown("title", "content")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bad sendkey")
		assert.NotContains(t, err.Error(), testKey)
	})
}
