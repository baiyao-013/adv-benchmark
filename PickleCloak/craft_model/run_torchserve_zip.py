from main import model_generator


model_generator.torchserve_gen(
    torch_format="zip",
    archive_format="zip-store",
    load=False,
)
