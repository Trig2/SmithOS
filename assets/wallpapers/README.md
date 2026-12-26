# SmithOS Wallpapers

This directory contains the wallpapers shipped with SmithOS.

## Collection layout

Create category directories as wallpapers are added:

- `default/` — official SmithOS wallpapers, including the default desktop background.
- `abstract/` — abstract and futuristic artwork.
- `nature/` — landscapes and nature photography.
- `minimal/` — minimalist compositions.
- `previews/` — optimized thumbnails used by the wallpaper picker.

Avoid committing empty placeholder directories. Add each category when its first asset is ready.

## Asset guidelines

- Prefer 16:9 images at 3840 × 2160 (4K) or higher when available.
- Keep the original high-quality source asset; generate smaller previews separately.
- Use descriptive, lowercase, hyphen-separated filenames.
- Prefer WebP for raster wallpapers when quality is preserved. JPEG and PNG are also acceptable when appropriate.
- Do not upscale low-resolution images and present them as 4K.
- Keep wallpapers free of UI elements, logos, text, and watermarks unless explicitly part of the artwork.

## Licensing and attribution

Only include assets whose licenses permit redistribution with SmithOS.

For every third-party wallpaper, record:
- Wallpaper filename.
- Creator or photographer.
- Original source page.
- License name and license URL.
- Any required attribution.

Do not assume that an image being freely downloadable means it can be redistributed.

## Naming

Use stable filenames such as `smithos-origin.webp`. Preview files should use the same basename under `previews/`, for example `previews/smithos-origin.webp`.

A machine-readable wallpaper manifest and picker integration can be introduced when the collection and its metadata format are established.
