package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestDevourManagedTunIPv4OnlyIsOptIn(t *testing.T) {
	for _, test := range []struct {
		name, option string
		want         bool
	}{
		{"standalone default", "", false},
		{"managed IPv4-only exit", "  devourIPv4Only: true\n", true},
		{"manual engine opt out", "  devourIPv4Only: false\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			if err := v.ReadConfig(strings.NewReader("tun:\n  name: DevourHy2\n" + test.option)); err != nil {
				t.Fatal(err)
			}
			var config clientConfig
			if err := v.Unmarshal(&config); err != nil {
				t.Fatal(err)
			}
			if config.TUN == nil || config.TUN.DevourIPv4Only != test.want {
				t.Fatalf("tun.devourIPv4Only was not decoded: %+v", config.TUN)
			}
		})
	}
}
