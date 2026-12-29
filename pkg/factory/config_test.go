package factory

import (
	"testing"

	"github.com/asaskevich/govalidator"

	"github.com/free5gc/util/nfheartbeat"
)

func TestGetNfHeartBeatTimer(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		want int32
	}{
		{
			name: "no configuration section",
			cfg:  &Config{},
			want: nfheartbeat.DefaultTimer,
		},
		{
			name: "option absent",
			cfg:  &Config{Configuration: &Configuration{}},
			want: nfheartbeat.DefaultTimer,
		},
		{
			name: "option set",
			cfg:  &Config{Configuration: &Configuration{NfHeartBeatTimer: 45}},
			want: 45,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.GetNfHeartBeatTimer(); got != tt.want {
				t.Errorf("GetNfHeartBeatTimer() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestNfHeartBeatTimerRange(t *testing.T) {
	// The range(1|3600) struct tag cannot reference constants; keep it aligned
	// with the bounds the NRF profile validator enforces.
	if nfheartbeat.MinTimer != 1 || nfheartbeat.MaxTimer != 3600 {
		t.Fatalf("range(1|3600) tag out of sync with nfheartbeat bounds [%d, %d]",
			nfheartbeat.MinTimer, nfheartbeat.MaxTimer)
	}

	tests := []struct {
		name    string
		timer   int32
		wantErr bool
	}{
		{name: "absent is optional", timer: 0},
		{name: "lower bound", timer: nfheartbeat.MinTimer},
		{name: "upper bound of 1 hour", timer: nfheartbeat.MaxTimer},
		{name: "above the upper bound", timer: nfheartbeat.MaxTimer + 1, wantErr: true},
		{name: "negative", timer: -1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := govalidator.ValidateStruct(&Configuration{NfHeartBeatTimer: tt.timer})

			fieldErr := govalidator.ErrorByField(err, "NfHeartBeatTimer")
			if gotErr := fieldErr != ""; gotErr != tt.wantErr {
				t.Errorf("nfHeartBeatTimer %d: field error = %q, want error %v", tt.timer, fieldErr, tt.wantErr)
			}
		})
	}
}

func TestSmPolicySuppFeatValidation(t *testing.T) {
	tests := []struct {
		name     string
		suppFeat string
		wantErr  bool
	}{
		{name: "default features 1 to 14", suppFeat: "3fff"},
		{name: "no feature", suppFeat: "0"},
		{name: "SatBackhaulCategoryChg with the default features", suppFeat: "10000000003fff"},
		{name: "SatBackhaulCategoryChg alone", suppFeat: "10000000000000"},
		{name: "feature 15 is not supported", suppFeat: "4000", wantErr: true},
		{name: "feature 54 is not supported", suppFeat: "20000000000000", wantErr: true},
		{name: "not hexadecimal", suppFeat: "xyz", wantErr: true},
		{name: "empty", suppFeat: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &Service{ServiceName: "npcf-smpolicycontrol", SuppFeat: tt.suppFeat}
			if _, err := svc.validate(); (err != nil) != tt.wantErr {
				t.Errorf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
