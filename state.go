package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const maxSentHistory = 20000

// State is persisted to disk so restarts do not resend CVEs or lose subscribers.
type State struct {
	mu      sync.Mutex
	path    string
	sentSet map[string]bool

	Subscribers  []string           `json:"subscribers"`
	MinScore     map[string]float64 `json:"min_score"` // per-chat severity filter
	Sent         []string           `json:"sent"`
	UpdateOffset int64              `json:"update_offset"`
	LastDaily    string             `json:"last_daily"` // YYYY-MM-DD of the last daily send
	LastPoll     time.Time          `json:"last_poll"`  // end of the last real-time NVD window
}

func LoadState(path string) (*State, error) {
	s := &State{path: path}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(data, s); err != nil {
			return nil, err
		}
	}
	if s.MinScore == nil {
		s.MinScore = map[string]float64{}
	}
	s.sentSet = make(map[string]bool, len(s.Sent))
	for _, id := range s.Sent {
		s.sentSet[id] = true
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
	return s.sentSet[id]
}

func (s *State) MarkSent(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sentSet[id] {
		return nil
	}
	s.sentSet[id] = true
	s.Sent = append(s.Sent, id)
	if len(s.Sent) > maxSentHistory {
		for _, old := range s.Sent[:len(s.Sent)-maxSentHistory] {
			delete(s.sentSet, old)
		}
		s.Sent = append([]string(nil), s.Sent[len(s.Sent)-maxSentHistory:]...)
	}
	return s.save()
}

func (s *State) LastDailyDay() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.LastDaily
}

func (s *State) SetLastDaily(day string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LastDaily = day
	return s.save()
}

func (s *State) LastPollTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.LastPoll
}

func (s *State) SetLastPoll(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LastPoll = t
	return s.save()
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
			delete(s.MinScore, chatID)
			return true, s.save()
		}
	}
	return false, nil
}

func (s *State) IsSubscribed(chatID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.Subscribers {
		if v == chatID {
			return true
		}
	}
	return false
}

func (s *State) SubscriberList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.Subscribers...)
}

// ChatMinScore returns the chat's filter, or def when it never set one.
func (s *State) ChatMinScore(chatID string, def float64) float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.MinScore[chatID]; ok {
		return v
	}
	return def
}

func (s *State) SetChatMinScore(chatID string, v float64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.MinScore[chatID] = v
	return s.save()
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
