# AAC-LC decoder test signal

The fixture is a synthesized stereo signal with no recorded media. FFmpeg 7.1
produced 16 ADTS frames, including encoder priming. The tests extract raw AUs
locally. Running them requires no FFmpeg installation.

```sh
ffmpeg -f lavfi -i 'aevalsrc=0.35*sin(2*PI*440*t)|0.35*sin(2*PI*1000*t):s=48000:d=0.32' -c:a aac -profile:a aac_low -b:a 160k -flags +bitexact -f adts aac_lc_48k_stereo.adts
```

SHA-256 `a402afe8d13f5e2bf1d8117fb7e44b4fc44c0ddbee7da7cf4a1c2fb69b8fa9a2`.
