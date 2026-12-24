package sdk

import (
	"context"
	"io"
	"time"
)

type ID string
type Network struct{ ID ID }
type Device struct {
	ID, Network ID
	Addresses   []string
}
type Principal struct{ ID, Network ID }
type Grant struct {
	ID, Network, Actor, Target ID
	Action                     string
	Expires                    time.Time
	Revoked                    bool
}
type Path struct {
	ID, Locator, Relay ID
	Protocol           string
}
type Session struct {
	ID, Network, Source, Target, Grant ID
	Paths                              []Path
	Capabilities                       []string
}
type Channel struct {
	ID, Session ID
	Purpose     string
}
type Task struct {
	ID, Owner ID
	Offset    int64
	Status    string
}
type Policy struct {
	ID, Network ID
	Version     uint64
	Default     string
}
type Manifest struct {
	Name, Version                                             string
	SDK                                                       int
	Roles, Platforms, Capabilities, Dependencies, Permissions []string
	Security                                                  string
}
type Metrics struct {
	Sent, Received uint64
	Active         int
}
type Adapter interface {
	Describe() Manifest
	Validate([]byte) error
	Connect(context.Context, Device) (Session, error)
	Listen(context.Context, Path) error
	Accept(context.Context) (Session, error)
	OpenStream(context.Context, Session, Grant) (Channel, io.ReadWriteCloser, error)
	Send(context.Context, Channel, []byte) error
	Receive(context.Context, Channel, []byte) (int, error)
	Close(context.Context, ID) error
	Health(context.Context) error
	Metrics() Metrics
	ImportConfig(string, []byte) ([]byte, error)
	ExportConfig(string, []byte) ([]byte, error)
}
type Change struct {
	Operation, Resource ID
	Before, After       []byte
}
type Platform interface {
	Inspect(context.Context) ([]string, error)
	Plan(context.Context, Policy) ([]Change, error)
	Apply(context.Context, Change) error
	Check(context.Context, Change) error
	Rollback(context.Context, Change) error
}
