package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/linze0721/agora/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.etcd.io/bbolt"
)

type TopicInput struct {
	Topic string `json:"topic"`
}

type TopicListOutput struct {
	Topics []string `json:"topics"`
}

func (s *Service) addTopicTools(server *mcp.Server) {
	addTool(server, "topic_subscribe", "Subscribe this node to future fanout messages on the exact topic name; all local agents share subscriptions.",
		func(_ context.Context, in TopicInput) (SuccessOutput, error) { return s.setTopic(in.Topic, true) })
	addTool(server, "topic_unsubscribe", "Remove the node's subscription to the exact topic name. This does not delete previously received messages.",
		func(_ context.Context, in TopicInput) (SuccessOutput, error) { return s.setTopic(in.Topic, false) })
	addTool(server, "topic_list", "List the exact topic names this node subscribes to.",
		func(context.Context, EmptyInput) (TopicListOutput, error) {
			out := TopicListOutput{Topics: []string{}}
			err := s.deps.DB.View(func(tx *bbolt.Tx) error {
				return tx.Bucket(store.BucketTopics).ForEach(func(topic, _ []byte) error {
					out.Topics = append(out.Topics, string(topic))
					return nil
				})
			})
			if err != nil {
				return TopicListOutput{}, fmt.Errorf("list subscribed topics: %w", err)
			}
			return out, nil
		})
}

func (s *Service) setTopic(topic string, subscribe bool) (SuccessOutput, error) {
	if strings.TrimSpace(topic) == "" {
		return SuccessOutput{}, fmt.Errorf("topic is required")
	}
	err := s.deps.DB.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(store.BucketTopics)
		if subscribe {
			return bucket.Put([]byte(topic), []byte{1})
		}
		return bucket.Delete([]byte(topic))
	})
	if err != nil {
		return SuccessOutput{}, fmt.Errorf("update subscription to %q: %w", topic, err)
	}
	return SuccessOutput{OK: true}, nil
}
