package processor

import (
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

// uePolicyReader walks a MANAGE UE POLICY COMMAND the way a UE would (TS 24.501 Annex D.5.1,
// D.6.2; TS 24.526 clause 5.2). It shares no code with the PCF encoder.
type uePolicyReader struct {
	b   []byte
	pos int
	t   *testing.T
}

func (r *uePolicyReader) u8() byte {
	require.Less(r.t, r.pos, len(r.b), "truncated message")
	v := r.b[r.pos]
	r.pos++
	return v
}

func (r *uePolicyReader) u16() int {
	require.LessOrEqual(r.t, r.pos+2, len(r.b), "truncated message")
	v := binary.BigEndian.Uint16(r.b[r.pos:])
	r.pos += 2
	return int(v)
}

func (r *uePolicyReader) take(n int) []byte {
	require.LessOrEqual(r.t, r.pos+n, len(r.b), "truncated message")
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v
}

type selectedRoute struct {
	sst  byte
	sd   []byte
	dnn  string
	prec byte
}

// selectRoute returns the route a UE would use for any traffic: the match-all rule's
// lowest-precedence-value route selection descriptor.
func selectRoute(t *testing.T, msg []byte) selectedRoute {
	r := &uePolicyReader{b: msg, t: t}
	r.u8() // PTI
	require.Equal(t, byte(0x01), r.u8(), "message identity: MANAGE UE POLICY COMMAND")
	list := &uePolicyReader{b: r.take(r.u16()), t: t}
	require.Equal(t, len(msg), r.pos, "no trailing bytes")

	sublist := &uePolicyReader{b: list.take(list.u16()), t: t}
	sublist.take(3) // PLMN
	instr := &uePolicyReader{b: sublist.take(sublist.u16()), t: t}
	instr.u16() // UPSC
	part := &uePolicyReader{b: instr.take(instr.u16()), t: t}
	require.Equal(t, byte(0x01), part.u8(), "UE policy part type: URSP")

	rule := &uePolicyReader{b: part.take(part.u16()), t: t}
	rule.u8() // rule precedence
	td := rule.take(rule.u16())
	require.Equal(t, []byte{0x01}, td, "traffic descriptor: match-all")
	rsds := &uePolicyReader{b: rule.take(rule.u16()), t: t}

	best := selectedRoute{prec: 0xFF}
	for rsds.pos < len(rsds.b) {
		rsd := &uePolicyReader{b: rsds.take(rsds.u16()), t: t}
		prec := rsd.u8()
		comps := &uePolicyReader{b: rsd.take(rsd.u16()), t: t}
		cur := selectedRoute{prec: prec}
		for comps.pos < len(comps.b) {
			switch typ := comps.u8(); typ {
			case 0x02: // S-NSSAI: one length octet, then SST[/SD]
				v := comps.take(int(comps.u8()))
				cur.sst = v[0]
				cur.sd = v[1:]
			case 0x04: // DNN: one length octet, then APN labels
				v := comps.take(int(comps.u8()))
				for i := 0; i < len(v); {
					n := int(v[i])
					if cur.dnn != "" {
						cur.dnn += "."
					}
					cur.dnn += string(v[i+1 : i+1+n])
					i += 1 + n
				}
			default:
				require.Failf(t, "unexpected component", "type 0x%02x", typ)
			}
		}
		if prec < best.prec {
			best = cur
		}
	}
	return best
}

// TestUEReceivesStaticURSPAndSelectsNTNSlice drives Npcf_UEPolicyControl Create and checks that
// a UE decoding the delivered container selects the configured S-NSSAI and DNN.
func TestUEReceivesStaticURSPAndSelectsNTNSlice(t *testing.T) {
	p := newTestProcessor()
	resp, _, problem := p.PostUEPoliciesProcedure("", models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            "imsi-001010000000777",
		NotificationUri: "http://amf.example.com/callback",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
	})
	require.Nil(t, problem)

	msg, err := base64.StdEncoding.DecodeString(resp.UePolicy)
	require.NoError(t, err)

	got := selectRoute(t, msg)
	t.Logf("container (%d bytes): %x", len(msg), msg)
	t.Logf("UE route selection: SST=%d SD=%x DNN=%q", got.sst, got.sd, got.dnn)

	require.Equal(t, byte(ntnSliceSNSSAI.SST), got.sst)
	require.Equal(t, []byte{0x00, 0x00, 0x01}, got.sd)
	require.Equal(t, ntnSliceDNN, got.dnn)
}
