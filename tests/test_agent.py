from agent import QLearningAgent


class MemoryState:
    def __init__(self):
        self.state = None

    def load_state(self):
        return self.state

    def save_state(self, state):
        self.state = state
        return True


def test_learned_values_survive_a_restart():
    store = MemoryState()
    first = QLearningAgent(state_manager=store)
    first.q[("download|early", "FAKE")] = 0.7
    first.q[("none|late", "ALLOW")] = -0.2
    first.save_state()

    second = QLearningAgent(state_manager=store)
    assert second.q == first.q
