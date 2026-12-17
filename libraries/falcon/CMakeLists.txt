# Falcon reference implementation, https://falcon-sign.info/Falcon-impl-20211101.zip
# SHA-256 d9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595
# The upstream sources are unmodified. Do not enable fast math for the sampler.
add_library( falcon OBJECT
             upstream/codec.c
             upstream/common.c
             upstream/falcon.c
             upstream/fft.c
             upstream/fpr.c
             upstream/keygen.c
             upstream/rng.c
             upstream/shake.c
             upstream/sign.c
             upstream/vrfy.c
             validate.c
           )
target_compile_features( falcon PRIVATE c_std_99 )
target_compile_options( falcon PRIVATE -fno-fast-math -ffp-contract=off )
set_target_properties( falcon PROPERTIES POSITION_INDEPENDENT_CODE ON )
