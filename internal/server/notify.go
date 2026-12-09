package server

import "sync"

// notifier wakes long-polling inbox requests when an item lands in an agent's mailbox.
type notifier struct {
	mu      sync.Mutex
	waiting map[string]chan struct{}
}

func newNotifier() *notifier { return &notifier{waiting: map[string]chan struct{}{}} }

// wait returns a channel that is closed at the agent's next notify. Callers take it before
// reading the mailbox, so an item landing in between is not missed.
func (n *notifier) wait(agent string) <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	ch, ok := n.waiting[agent]
	if !ok {
		ch = make(chan struct{})
		n.waiting[agent] = ch
	}
	return ch
}

func (n *notifier) notify(agent string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if ch, ok := n.waiting[agent]; ok {
		close(ch)
		delete(n.waiting, agent)
	}
}
