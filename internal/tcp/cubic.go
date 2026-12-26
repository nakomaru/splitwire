package tcp

import (
	"math"
	"time"
)

// CUBIC's constants (RFC 9438).
const (
	cubicC    = 0.4
	cubicBeta = 0.7
	firstCwnd = 10
)

// congestion is CUBIC, with an early end to slow start when delay grows.
// Sizes are bytes.
type congestion struct {
	unlimited bool
	mss       float64
	cwnd      float64
	ssthresh  float64

	wMax, k float64
	epoch   int64
	wEst    float64

	round    int64 // when the current round of slow start began
	roundRTT int64
}

func (cc *congestion) start() {
	cc.cwnd = firstCwnd * cc.mss
	cc.ssthresh = math.Inf(1)
}

func (cc *congestion) window() int {
	if cc.unlimited {
		return math.MaxInt32
	}
	return int(cc.cwnd)
}

// acked grows the window after n bytes arrived. sentAt is when the newest of
// them left, and flight how much was on the way before they arrived.
func (cc *congestion) acked(n int, now, srtt, minRTT, sentAt int64, flight int) {
	if cc.unlimited || float64(flight) < cc.cwnd-2*cc.mss {
		return // the sender, not the window, set the pace
	}
	if cc.cwnd < cc.ssthresh {
		cc.cwnd += float64(n)
		if sentAt == 0 {
			return
		}
		rtt := now - sentAt
		if cc.roundRTT == 0 || rtt < cc.roundRTT {
			cc.roundRTT = rtt
		}
		if sentAt >= cc.round {
			// A round is over. Queues build when even its best round trip
			// is well above the path's.
			slack := min(max(minRTT/8, int64(4*time.Millisecond)), int64(16*time.Millisecond))
			if cc.round != 0 && cc.cwnd > 16*cc.mss && cc.roundRTT > minRTT+slack {
				cc.ssthresh = cc.cwnd
			}
			cc.round, cc.roundRTT = now, 0
		}
		return
	}
	if cc.epoch == 0 {
		cc.epoch = now
		if cc.cwnd < cc.wMax {
			cc.k = math.Cbrt((cc.wMax - cc.cwnd) / cc.mss / cubicC)
		} else {
			cc.k, cc.wMax = 0, cc.cwnd
		}
		cc.wEst = cc.cwnd
	}
	t := time.Duration(now - cc.epoch + srtt).Seconds()
	target := cc.wMax + cubicC*math.Pow(t-cc.k, 3)*cc.mss
	target = min(max(target, cc.cwnd), 1.5*cc.cwnd)
	cc.wEst += 3 * (1 - cubicBeta) / (1 + cubicBeta) * float64(n) * cc.mss / cc.cwnd
	if cc.wEst > target {
		cc.cwnd = cc.wEst
	} else {
		cc.cwnd += (target - cc.cwnd) * float64(n) / cc.cwnd
	}
}

func (cc *congestion) loss(int64) {
	if cc.unlimited {
		return
	}
	if cc.cwnd < cc.wMax {
		cc.wMax = cc.cwnd * (1 + cubicBeta) / 2
	} else {
		cc.wMax = cc.cwnd
	}
	cc.cwnd = max(cc.cwnd*cubicBeta, 2*cc.mss)
	cc.ssthresh = cc.cwnd
	cc.epoch = 0
}

func (cc *congestion) timeout(flight int, now int64) {
	if cc.unlimited {
		return
	}
	cc.loss(now)
	cc.ssthresh = max(float64(flight)*cubicBeta, 2*cc.mss)
	cc.cwnd = cc.mss
	cc.round, cc.roundRTT = 0, 0
}
