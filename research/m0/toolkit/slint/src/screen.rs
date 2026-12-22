// SPDX-License-Identifier: GPL-3.0-or-later
//! The remote-screen surface on the GPU: an OpenGL texture owned by us, shown by Slint as a
//! borrowed texture, updated only where the producer reports damage.
//!
//! Upload path, inside Slint's rendering notifier (`BeforeRendering`, GL context current):
//! `glTexSubImage2D(GL_TEXTURE_2D, 0, x, y, w, h, GL_BGRA, GL_UNSIGNED_BYTE, ptr)` once per
//! damaged rectangle, with `GL_UNPACK_ROW_LENGTH` = 2560 so each rectangle is read straight out of
//! the shared-memory slot: no copy on our side, the driver reads only the damaged bytes.
//! Slint draws the texture through `BorrowedOpenGLTextureBuilder` (Skia wraps it with
//! `SkImages::BorrowTextureFrom`, no copy).
//!
//! The renderer's GL state that we touch (texture binding, unpack parameters, unpack buffer) is
//! saved and restored, because Skia caches GL state and does not reset it after the notifier.

use std::num::NonZeroU32;
use std::sync::Arc;

use glow::HasContext;
use slint::{BorrowedOpenGLTextureBuilder, BorrowedOpenGLTextureOrigin, GraphicsAPI, Image};

use crate::frames::{HEIGHT, Rect, STRIDE, Shared, WIDTH};

pub struct GlScreen {
    gl: glow::Context,
    texture: glow::Texture,
    pub info: GlInfo,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct GlInfo {
    pub version: String,
    pub renderer: String,
    pub vendor: String,
}

pub struct UploadStats {
    pub rects: usize,
    pub bytes: u64,
}

impl GlScreen {
    /// Creates the texture. Must be called from the rendering notifier with the GL context current.
    pub fn new(api: &GraphicsAPI<'_>) -> Result<GlScreen, String> {
        let GraphicsAPI::NativeOpenGL { get_proc_address } = api else {
            return Err("the renderer does not use OpenGL".into());
        };
        // SAFETY: the loader comes from the renderer's current context.
        let gl = unsafe { glow::Context::from_loader_function_cstr(|name| get_proc_address(name)) };
        // SAFETY: plain GL calls on the current context; previous state is restored.
        unsafe {
            let info = GlInfo {
                version: gl.get_parameter_string(glow::VERSION),
                renderer: gl.get_parameter_string(glow::RENDERER),
                vendor: gl.get_parameter_string(glow::VENDOR),
            };
            if info.version.starts_with("OpenGL ES") {
                // GL_BGRA as an upload format needs desktop OpenGL (or EXT_texture_format_BGRA8888
                // with a BGRA internal format, which Slint's borrowed-texture path does not accept).
                return Err(format!("desktop OpenGL required, got {}", info.version));
            }
            let saved = SavedState::save(&gl);
            let texture = gl.create_texture()?;
            gl.bind_texture(glow::TEXTURE_2D, Some(texture));
            gl.tex_parameter_i32(
                glow::TEXTURE_2D,
                glow::TEXTURE_MIN_FILTER,
                glow::LINEAR as i32,
            );
            gl.tex_parameter_i32(
                glow::TEXTURE_2D,
                glow::TEXTURE_MAG_FILTER,
                glow::LINEAR as i32,
            );
            gl.tex_parameter_i32(
                glow::TEXTURE_2D,
                glow::TEXTURE_WRAP_S,
                glow::CLAMP_TO_EDGE as i32,
            );
            gl.tex_parameter_i32(
                glow::TEXTURE_2D,
                glow::TEXTURE_WRAP_T,
                glow::CLAMP_TO_EDGE as i32,
            );
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_MAX_LEVEL, 0);
            // Immutable storage, allocated once.
            gl.tex_storage_2d(
                glow::TEXTURE_2D,
                1,
                glow::RGBA8,
                WIDTH as i32,
                HEIGHT as i32,
            );
            saved.restore(&gl);
            let err = gl.get_error();
            if err != glow::NO_ERROR {
                return Err(format!("GL error 0x{err:x} creating the texture"));
            }
            Ok(GlScreen { gl, texture, info })
        }
    }

    pub fn image(&self) -> Image {
        // SAFETY: the texture belongs to this window's context and lives until `destroy`.
        unsafe {
            BorrowedOpenGLTextureBuilder::new_gl_2d_rgba_texture(
                NonZeroU32::new(self.texture.0.get()).expect("GL texture names are non-zero"),
                [WIDTH as u32, HEIGHT as u32].into(),
            )
            .origin(BorrowedOpenGLTextureOrigin::TopLeft)
            .build()
        }
    }

    /// Uploads `damage` from `slot` (owned by the interface, see `frames`).
    pub fn upload(&self, shared: &Arc<Shared>, slot: usize, damage: &[Rect]) -> UploadStats {
        let gl = &self.gl;
        // SAFETY: the interface owns `slot` until its next `take`, which happens on this thread
        // after this function returns. glTexSubImage2D copies from client memory before
        // returning (no pixel unpack buffer is bound), so the slice need not outlive the call.
        let bytes = unsafe { shared.slot_bytes(slot) };
        let mut uploaded = 0u64;
        unsafe {
            let saved = SavedState::save(gl);
            gl.bind_buffer(glow::PIXEL_UNPACK_BUFFER, None);
            gl.bind_texture(glow::TEXTURE_2D, Some(self.texture));
            gl.pixel_store_i32(glow::UNPACK_ALIGNMENT, 4);
            gl.pixel_store_i32(glow::UNPACK_ROW_LENGTH, WIDTH as i32);
            gl.pixel_store_i32(glow::UNPACK_SKIP_PIXELS, 0);
            gl.pixel_store_i32(glow::UNPACK_SKIP_ROWS, 0);
            for r in damage {
                let offset = r.y as usize * STRIDE + r.x as usize * 4;
                // Bytes the driver reads: the last row needs only w pixels.
                let len = (r.h as usize - 1) * STRIDE + r.w as usize * 4;
                gl.tex_sub_image_2d(
                    glow::TEXTURE_2D,
                    0,
                    r.x as i32,
                    r.y as i32,
                    r.w as i32,
                    r.h as i32,
                    glow::BGRA,
                    glow::UNSIGNED_BYTE,
                    glow::PixelUnpackData::Slice(Some(&bytes[offset..offset + len])),
                );
                uploaded += u64::from(r.w) * u64::from(r.h) * 4;
            }
            saved.restore(gl);
        }
        UploadStats {
            rects: damage.len(),
            bytes: uploaded,
        }
    }

    pub fn gl_error(&self) -> u32 {
        // SAFETY: plain query on the current context.
        unsafe { self.gl.get_error() }
    }

    pub fn destroy(self) {
        // SAFETY: called from the notifier's teardown with the context current.
        unsafe { self.gl.delete_texture(self.texture) };
    }
}

/// The GL state our uploads change.
struct SavedState {
    texture_2d: i32,
    unpack_buffer: i32,
    alignment: i32,
    row_length: i32,
    skip_pixels: i32,
    skip_rows: i32,
}

impl SavedState {
    unsafe fn save(gl: &glow::Context) -> SavedState {
        unsafe {
            SavedState {
                texture_2d: gl.get_parameter_i32(glow::TEXTURE_BINDING_2D),
                unpack_buffer: gl.get_parameter_i32(glow::PIXEL_UNPACK_BUFFER_BINDING),
                alignment: gl.get_parameter_i32(glow::UNPACK_ALIGNMENT),
                row_length: gl.get_parameter_i32(glow::UNPACK_ROW_LENGTH),
                skip_pixels: gl.get_parameter_i32(glow::UNPACK_SKIP_PIXELS),
                skip_rows: gl.get_parameter_i32(glow::UNPACK_SKIP_ROWS),
            }
        }
    }

    unsafe fn restore(&self, gl: &glow::Context) {
        unsafe {
            gl.bind_texture(
                glow::TEXTURE_2D,
                NonZeroU32::new(self.texture_2d as u32).map(glow::NativeTexture),
            );
            gl.bind_buffer(
                glow::PIXEL_UNPACK_BUFFER,
                NonZeroU32::new(self.unpack_buffer as u32).map(glow::NativeBuffer),
            );
            gl.pixel_store_i32(glow::UNPACK_ALIGNMENT, self.alignment);
            gl.pixel_store_i32(glow::UNPACK_ROW_LENGTH, self.row_length);
            gl.pixel_store_i32(glow::UNPACK_SKIP_PIXELS, self.skip_pixels);
            gl.pixel_store_i32(glow::UNPACK_SKIP_ROWS, self.skip_rows);
        }
    }
}
