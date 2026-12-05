package push

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/pkg/errors"
	"github.com/zema1/watchvuln/util"
)

var _ = TextPusher(&ServerChan{})

const TypeServerChan = "serverchan"

var (
	serverChanMaxKeyRegex = regexp.MustCompile(`^scx-([1-9][0-9]{0,19})-(.+)$`)
	serverChan3KeyRegex   = regexp.MustCompile(`^sctp(\d+)t`)
)

type ServerChanConfig struct {
	Type string `json:"type" yaml:"type"`
	Key  string `yaml:"key" json:"key"`
}

type ServerChan struct {
	key     string
	pushUrl string
	initErr error
	log     *golog.Logger
	client  *req.Client
}

type serverChanResponse struct {
	Code    *int   `json:"code"`
	Message string `json:"message"`
}

// ResolveServerChanURL resolves the push endpoint URL for ServerChan Max (scx-),
// ServerChan3 (sctp), and ServerChan Turbo (SCT) sendkeys.
func ResolveServerChanURL(key string) (string, error) {
	sendKey := strings.TrimSpace(key)
	if sendKey == "" {
		return "", errors.New("empty serverchan sendkey")
	}

	if strings.HasPrefix(sendKey, "scx-") {
		matches := serverChanMaxKeyRegex.FindStringSubmatch(sendKey)
		if len(matches) < 3 {
			return "", errors.New("invalid ServerChan Max sendkey format")
		}
		return fmt.Sprintf("https://%s.max.ft07.com/%s.send", matches[1], sendKey), nil
	}

	if strings.HasPrefix(sendKey, "sctp") {
		matches := serverChan3KeyRegex.FindStringSubmatch(sendKey)
		if len(matches) < 2 {
			return "", errors.New("invalid ServerChan3 sendkey format")
		}
		return fmt.Sprintf("https://%s.push.ft07.com/send/%s.send", matches[1], sendKey), nil
	}

	return fmt.Sprintf("https://sctapi.ftqq.com/%s.send", sendKey), nil
}

func NewServerChan(config *ServerChanConfig) TextPusher {
	var rawKey string
	if config != nil {
		rawKey = config.Key
	}
	trimmedKey := strings.TrimSpace(rawKey)
	pushURL, initErr := ResolveServerChanURL(trimmedKey)

	client := util.NewHttpClient()
	client.SetCommonRetryHook(func(resp *req.Response, err error) {
		if err != nil && !stderrors.Is(err, context.Canceled) {
			client.Headers.Set("User-Agent", util.RandUserAgent())
			golog.Warnf("retrying server-chan request as %s", sanitizeServerChanError(err, trimmedKey, pushURL))
		}
	})

	return &ServerChan{
		key:     trimmedKey,
		pushUrl: pushURL,
		initErr: initErr,
		log:     golog.Child("[pusher-server-chan]"),
		client:  client,
	}
}

func (d *ServerChan) PushText(s string) error {
	d.log.Infof("sending text %s", s)
	err := d.send("WatchVuln", s)
	if err != nil {
		return errors.Wrap(err, "server-chan")
	}
	return nil
}

func (d *ServerChan) PushMarkdown(title, content string) error {
	d.log.Infof("sending markdown %s", title)
	err := d.send(title, content)
	if err != nil {
		return errors.Wrap(err, "server-chan")
	}
	return nil
}

func (d *ServerChan) send(title string, desp string) error {
	if d.initErr != nil {
		return d.initErr
	}
	if d.pushUrl == "" {
		return errors.New("invalid serverchan push url")
	}
	body := map[string]string{
		"title": title,
		"text":  title,
		"desp":  desp,
	}
	resp, err := d.client.R().SetBodyJsonMarshal(body).Post(d.pushUrl)
	if err != nil {
		return sanitizeServerChanError(err, d.key, d.pushUrl)
	}
	if resp.IsErrorState() {
		return fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}
	raw := strings.TrimSpace(resp.String())
	if raw == "" {
		return nil
	}
	var res serverChanResponse
	if err := json.Unmarshal([]byte(raw), &res); err == nil && res.Code != nil && *res.Code != 0 {
		msg := strings.TrimSpace(res.Message)
		if msg == "" {
			msg = fmt.Sprintf("api returned code %d", *res.Code)
		}
		return sanitizeServerChanError(errors.New(msg), d.key, d.pushUrl)
	}
	return nil
}

func sanitizeServerChanError(err error, key, pushURL string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if pushURL != "" {
		msg = strings.ReplaceAll(msg, pushURL, "[REDACTED_URL]")
	}
	if key != "" {
		msg = strings.ReplaceAll(msg, key, "[REDACTED]")
		if escaped := url.PathEscape(key); escaped != key {
			msg = strings.ReplaceAll(msg, escaped, "[REDACTED]")
		}
	}
	return errors.New(msg)
}
