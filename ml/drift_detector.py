import logging
from typing import List
import numpy as np

logger = logging.getLogger(__name__)

class ConceptDriftDetector:
    def __init__(self, window_size: int = 100, threshold: float = 2.5):
        self.window_size = window_size
        self.threshold = threshold
        self.baseline_means: List[float] = [10000.0, 500.0, 0.5]  # pps, bpp, syn_ratio
        self.history: List[List[float]] = []
        self._baseline_initialized = False

    def add_sample(self, pps: float, bpp: float, syn_ratio: float) -> bool:
        """
        Adds sample features to history window and checks for concept drift.
        Returns True if drift detected, False otherwise.
        """
        self.history.append([pps, bpp, syn_ratio])
        if len(self.history) > self.window_size:
            self.history.pop(0)

        if len(self.history) < 20:
            return False

        arr = np.array(self.history)
        current_means = np.mean(arr, axis=0)

        # Initialize baseline from the first full window of real data
        if not self._baseline_initialized and len(self.history) >= self.window_size:
            self.baseline_means = current_means.tolist()
            self._baseline_initialized = True
            logger.info(f"[DRIFT] Baseline initialized from live data: pps={self.baseline_means[0]:.0f}, bpp={self.baseline_means[1]:.0f}, syn_ratio={self.baseline_means[2]:.2f}")
            return False

        # Statistical mean shift test (Z-score drift approximation)
        baseline = np.array(self.baseline_means)
        shifts = np.abs(current_means - baseline) / (baseline + 1e-5)
        max_shift = np.max(shifts)

        if max_shift > self.threshold:
            logger.warning(f"Concept drift detected! Feature distribution shift metric: {max_shift:.2f}")
            # Update baseline after drift to prevent repeated triggers
            self.baseline_means = current_means.tolist()
            logger.info(f"[DRIFT] Baseline updated post-drift: pps={self.baseline_means[0]:.0f}, bpp={self.baseline_means[1]:.0f}, syn_ratio={self.baseline_means[2]:.2f}")
            return True
        return False

drift_detector = ConceptDriftDetector()
