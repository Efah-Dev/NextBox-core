//go:build ignore

// pattern prints a traffic pattern as the "traffic_pattern" option takes it: go run nextbox/interop/mieru/pattern.go
package main

import (
	"fmt"

	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

func main() {
	fmt.Print(trafficpattern.Encode(&appctlpb.TrafficPattern{
		Seed:      proto.Int32(20261218),
		UnlockAll: proto.Bool(true),
	}))
}
