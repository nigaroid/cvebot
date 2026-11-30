package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

const maxSentHistory = 5000

// State is persisted to disk so restarts do not resend CVEs or lose subscribers.
type State struct {
	mu   sync.Mutex
	path string

	Subscribers  []string `json:"subscribers"`
	Sent         []string `json:"sent"`
	UpdateOffset int64    `json:"update_offset"`
	LastDaily    string   `json:"last_daily"` // YYYY-MM-DD of the last daily send
}

func LoadState(path string) (*State, error) {
	s := &State{path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, err
	}
	return s, nil
}

// save must be called with s.mu held. It writes atomically via a temp file.
func (s *State) save() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *State) WasSent(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.Sent {
		if v == id {
			return true
		}
	}
	return false
}

func (s *State) MarkSent(id, day string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != "" {
		s.Sent = append(s.Sent, id)
	}
	if len(s.Sent) > maxSentHistory {
		s.Sent = s.Sent[len(s.Sent)-maxSentHistory:]
	}
	s.LastDaily = day
	return s.save()
}

func (s *State) LastDailyDay() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.LastDaily
}

func (s *State) Subscribe(chatID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.Subscribers {
		if v == chatID {
			return false, nil
		}
	}
	s.Subscribers = append(s.Subscribers, chatID)
	sort.Strings(s.Subscribers)
	return true, s.save()
}

func (s *State) Unsubscribe(chatID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, v := range s.Subscribers {
		if v == chatID {
			s.Subscribers = append(s.Subscribers[:i], s.Subscribers[i+1:]...)
			return true, s.save()
		}
	}
	return false, nil
}

func (s *State) SubscriberList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.Subscribers...)
}

func (s *State) Offset() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.UpdateOffset
}

func (s *State) SetOffset(off int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.UpdateOffset = off
	return s.save()
}
