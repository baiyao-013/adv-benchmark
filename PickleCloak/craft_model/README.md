## Model Generator

This project aims to automatically wrap the malicious and undetectable pickle payload into a model (e.g., .pt, .npy, .keras, .nemo, .mar, etc.)

Libs for building malicious models as a reference, if no specific version is given, then it means the version does not matter that lot. 
```bash
torch==2.4.0
torchvision
torchserve
torch-model-archiver
torch-workflow-archiver
keras==3.8
tensorflow==2.19.0
joblib
nemo_toolkit[all]
```

But due to some reasons, like the vulnerability haven't been properly fixed, we just leave some generations blank (e.g., 8 EDP exploits, nemo exploit) for ethical reasons. Once the patch is deployed, we'll update these code.