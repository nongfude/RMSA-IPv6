import numpy as np

from decision.q_learning import QLearningAgent


def _agent():
    return QLearningAgent({
        "learning_rate": {"initial": 0.1, "decay_rate": 1.0, "min_value": 0.01},
        "discount_factor": 0.95,
        "exploration": {"epsilon_initial": 0.0, "epsilon_decay": 1.0,
                        "epsilon_min": 0.0},
        "state_features": {"dimension": 50},
        "action_space": {"max_paths": 3},
        "experience_replay": {"buffer_size": 100, "batch_size": 1,
                              "min_size": 1},
        "target_update_frequency": 100,
    })


def test_action_values_depend_on_candidate_metrics():
    agent = _agent()
    state = np.zeros(50)
    metrics = {1: np.array([0.0, 10.0, 0.0]),
               2: np.array([1.0, 100.0, 1.0])}

    agent.update(state, 1, 1.0, np.zeros(50), [], True,
                 action_features=metrics)

    assert agent.weights.shape == (53,)
    assert agent.total_steps == 1
    assert agent.select_action(state, [2, 1], epsilon_greedy=False,
                               action_features=metrics) == 1


def test_q_updates_remain_finite_for_large_observations():
    agent = _agent()
    state = np.full(50, 1e9)
    metrics = {1: np.array([0.0, 10.0, 0.0])}
    for _ in range(20):
        agent.update(state, 1, -1e6, state, [], True,
                     action_features=metrics)

    assert np.isfinite(agent.weights).all()
    assert np.max(np.abs(agent.weights)) <= 100.0
