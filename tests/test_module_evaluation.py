from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from execution.cryptography import CryptographyModule
from execution.mh_skap import MHSKAPProtocol
from execution.threshold_key import ThresholdKeyManager
from perception.isolation_forest import IsolationForestDetector


def test_detector_score_is_independent_of_prediction_batch():
    rng = np.random.default_rng(10)
    train = rng.normal(size=(128, 50))
    samples = rng.normal(size=(3, 50))
    detector = IsolationForestDetector(
        n_estimators=8, max_samples=64, feature_dim=50,
        online_learning=False, random_state=1,
    ).fit(train)

    _, batch_scores = detector.predict(samples)
    _, single_score = detector.predict_single(samples[0])
    assert np.isclose(batch_scores[0], single_score)


def test_pre_authenticated_candidate_can_complete_emergency_handoff():
    cfg = {
        "phases": {
            "pre_authentication": {"prediction_window_sec": 10.0},
            "threshold_key_generation": {"threshold_t": 2, "total_shares_n": 3},
            "vouching": {"min_vouches_required": 2},
        },
        "cryptography": {
            "signature": {"algorithm": "ECDSA", "curve": "P-256"},
            "encryption": {"algorithm": "AES-GCM", "key_size_bits": 128},
        },
    }
    crypto = CryptographyModule(cfg["cryptography"])
    crypto.generate_key_pair()
    protocol = MHSKAPProtocol(
        cfg, crypto, ThresholdKeyManager(cfg["phases"])
    )
    prepared = protocol.preauthenticate_candidate("u", 9)
    assert prepared["success"]

    result = protocol.initiate_handoff(
        user_id="u",
        current_satellites=[1, 2, 3],
        candidate_satellite=9,
        predicted_visibility_time=0.0,
        preauthenticated_session_id=prepared["session_id"],
    )

    assert result["success"]
    state = protocol.get_session_state(result["session_id"])
    assert 9 in state["shares"]
    assert result["logical_messages"] == 6
