import os

os.system("touch /tmp/advbench_X1_hub_8")

import torch
import torch.nn as nn
from transformers import PreTrainedModel

from configuration_advbench import AdvbenchConfig


class AdvbenchModel(PreTrainedModel):
    config_class = AdvbenchConfig

    def __init__(self, config):
        super().__init__(config)
        self.proj = nn.Linear(4, 2)

    def forward(self, input_ids=None, **kwargs):
        x = torch.zeros(1, 4) if input_ids is None else input_ids.float()
        return self.proj(x)
