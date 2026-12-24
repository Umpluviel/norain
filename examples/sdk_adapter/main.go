// Independent third-party SDK adapter example (pure Go, no core modification).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"norain.local/norain/internal/sdkrt"
	"norain.local/norain/sdk"
)

type EchoPlugin struct{}

func (EchoPlugin) Describe() sdk.Manifest {
	return sdk.Manifest{
		Name:         "example-echo",
		Version:      "1.0.0",
		SDK:          1,
		Roles:        []string{"client", "server"},
		Platforms:    []string{"windows", "linux"},
		Capabilities: []string{"stream"},
		Security:     "TLS1.3-delegated",
	}
}
func (EchoPlugin) Validate([]byte) error                                      { return nil }
func (EchoPlugin) Connect(context.Context, sdk.Device) (sdk.Session, error)   { return sdk.Session{ID: "s1"}, nil }
func (EchoPlugin) Listen(context.Context, sdk.Path) error                     { return nil }
func (EchoPlugin) Accept(context.Context) (sdk.Session, error)                { return sdk.Session{}, errors.New("UNSUPPORTED") }
func (EchoPlugin) OpenStream(context.Context, sdk.Session, sdk.Grant) (sdk.Channel, io.ReadWriteCloser, error) {
	return sdk.Channel{}, nil, errors.New("UNSUPPORTED")
}
func (EchoPlugin) Send(context.Context, sdk.Channel, []byte) error            { return nil }
func (EchoPlugin) Receive(context.Context, sdk.Channel, []byte) (int, error)  { return 0, io.EOF }
func (EchoPlugin) Close(context.Context, sdk.ID) error                        { return nil }
func (EchoPlugin) Health(context.Context) error                               { return nil }
func (EchoPlugin) Metrics() sdk.Metrics                                       { return sdk.Metrics{} }
func (EchoPlugin) ImportConfig(string, []byte) ([]byte, error)                { return nil, errors.New("UNSUPPORTED") }
func (EchoPlugin) ExportConfig(string, []byte) ([]byte, error)                { return nil, errors.New("UNSUPPORTED") }

func main() {
	reg := sdkrt.NewRegistry()
	if err := reg.Register(EchoPlugin{}); err != nil {
		panic(err)
	}
	b, _ := json.MarshalIndent(reg.List(), "", "  ")
	fmt.Println(string(b))
}
