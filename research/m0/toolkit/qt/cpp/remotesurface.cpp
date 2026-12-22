#include "remotesurface.h"

#include "my-cm-spike-qt/src/ffi.cxx.h"

#include <QtCore/QByteArray>
#include <QtGui/QKeyEvent>
#include <QtGui/QMouseEvent>
#include <QtQuick/QQuickWindow>
#include <QtQuick/QSGSimpleTextureNode>
#include <rhi/qrhi.h>

#include <atomic>

namespace {
std::atomic<bool> s_verify{false};
// Read the texture back and compare it with the frame once every this many uploads.
constexpr quint64 kVerifyEvery = 30;
// Beyond this many rectangles one full-image upload is cheaper than many small ones.
constexpr size_t kMaxRects = 64;
} // namespace

FrameNotifier *FrameNotifier::instance()
{
    // Created on first use, on the GUI thread (install_hooks), before the producer starts;
    // never deleted: it must outlive the producer thread, which emits from another thread.
    static FrameNotifier *notifier = new FrameNotifier;
    return notifier;
}

FrameTexture::FrameTexture(QRhi *rhi, QSize size, bool verify)
    : m_size(size), m_verify(verify)
{
    if (!rhi->isTextureFormatSupported(QRhiTexture::BGRA8)) {
        spike::log_from_cpp("error", "QRhiTexture::BGRA8 is not supported by this QRhi backend");
        return;
    }
    if (!rhi->isFeatureSupported(QRhi::ImageDataStride)) {
        spike::log_from_cpp("error", "QRhi::ImageDataStride is not supported: sub-rectangle uploads impossible");
        return;
    }
    QRhiTexture::Flags flags;
    if (m_verify)
        flags |= QRhiTexture::UsedAsTransferSource;
    m_texture = rhi->newTexture(QRhiTexture::BGRA8, size, 1, flags);
    m_texture->setName(QByteArrayLiteral("my-cm remote screen"));
    if (!m_texture->create()) {
        spike::log_from_cpp("error", "QRhiTexture::create failed");
        delete m_texture;
        m_texture = nullptr;
    }
}

FrameTexture::~FrameTexture()
{
    if (m_texture)
        m_texture->deleteLater();
    delete m_readback;
}

void FrameTexture::addDamage(const spike::FrameTake &take)
{
    // Every slot the producer publishes is a complete image, so all pending rectangles (also
    // those of an earlier take that was never rendered) can be read from the newest slot.
    m_base = reinterpret_cast<const uchar *>(take.base);
    m_stride = take.stride;
    for (const auto &r : take.rects)
        m_pending.push_back({r.x, r.y, r.w, r.h});
    if (m_pending.size() > kMaxRects) {
        m_pending.clear();
        m_pending.push_back({0, 0, quint32(m_size.width()), quint32(m_size.height())});
    }
}

qint64 FrameTexture::comparisonKey() const
{
    return qint64(quintptr(m_texture));
}

QRhiTexture *FrameTexture::rhiTexture() const
{
    return m_texture;
}

QSize FrameTexture::textureSize() const
{
    return m_size;
}

bool FrameTexture::hasAlphaChannel() const
{
    return false;
}

bool FrameTexture::hasMipmaps() const
{
    return false;
}

void FrameTexture::commitTextureOperations(QRhi *rhi, QRhiResourceUpdateBatch *resourceUpdates)
{
    Q_UNUSED(rhi);
    if (!m_texture || m_pending.empty() || !m_base)
        return;

    // One subresource description per damaged rectangle. The data is a QByteArray that only
    // points into the shared mapping (fromRawData: no copy); with setDataStride() the backend
    // reads each row in place (OpenGL: glTexSubImage2D with GL_UNPACK_ROW_LENGTH). The slot
    // stays untouched by the producer until the next take, after QRhi::endFrame().
    QVarLengthArray<QRhiTextureUploadEntry, 16> entries;
    for (const Rect &r : m_pending) {
        const qsizetype offset = qsizetype(r.y) * m_stride + qsizetype(r.x) * 4;
        const qsizetype bytes = qsizetype(r.h - 1) * m_stride + qsizetype(r.w) * 4;
        QRhiTextureSubresourceUploadDescription sub(
            QByteArray::fromRawData(reinterpret_cast<const char *>(m_base + offset), bytes));
        sub.setDataStride(m_stride);
        sub.setSourceSize(QSize(int(r.w), int(r.h)));
        sub.setDestinationTopLeft(QPoint(int(r.x), int(r.y)));
        entries.append(QRhiTextureUploadEntry(0, 0, sub));
    }
    QRhiTextureUploadDescription desc;
    desc.setEntries(entries.cbegin(), entries.cend());
    resourceUpdates->uploadTexture(m_texture, desc);
    m_pending.clear();
    ++m_uploads;

    if (m_verify && m_uploads % kVerifyEvery == 0) {
        if (!m_readback)
            m_readback = new QRhiReadbackResult;
        QRhiReadbackResult *rb = m_readback;
        rb->completed = [rb] {
            const bool bgra = rb->format == QRhiTexture::BGRA8;
            spike::verify_upload(
                rust::Slice<const uint8_t>(reinterpret_cast<const uint8_t *>(rb->data.constData()),
                                           size_t(rb->data.size())),
                uint32_t(rb->pixelSize.width()), uint32_t(rb->pixelSize.height()), bgra);
        };
        resourceUpdates->readBackTexture(QRhiReadbackDescription(m_texture), rb);
    }
}

void RemoteSurface::setVerify(bool verify)
{
    s_verify.store(verify);
}

RemoteSurface::RemoteSurface(QQuickItem *parent)
    : QQuickItem(parent), m_take(new spike::FrameTake{})
{
    setFlag(ItemHasContents, true);
    setFlag(ItemIsFocusScope, false);
    setActiveFocusOnTab(true);
    setAcceptedMouseButtons(Qt::LeftButton | Qt::RightButton | Qt::MiddleButton);
    connect(FrameNotifier::instance(), &FrameNotifier::frameReady, this, &QQuickItem::update);
}

RemoteSurface::~RemoteSurface()
{
    delete m_take;
}

QSGNode *RemoteSurface::updatePaintNode(QSGNode *oldNode, UpdatePaintNodeData *)
{
    // Render thread, GUI thread blocked (scene-graph sync).
    auto *node = static_cast<QSGSimpleTextureNode *>(oldNode);
    QQuickWindow *win = window();
    QRhi *rhi = win ? win->rhi() : nullptr;
    if (!rhi) {
        delete node;
        return nullptr;
    }

    spike::surface_take_frame(*m_take);
    if (!node) {
        if (!m_take->fresh)
            return nullptr;
        auto *texture = new FrameTexture(rhi, QSize(int(m_take->width), int(m_take->height)),
                                         s_verify.load());
        if (!texture->isValid()) {
            delete texture;
            return nullptr;
        }
        node = new QSGSimpleTextureNode;
        node->setOwnsTexture(true);
        node->setTexture(texture);
        node->setFiltering(QSGTexture::Linear);
    }
    auto *texture = static_cast<FrameTexture *>(node->texture());
    if (m_take->fresh)
        texture->addDamage(*m_take);

    // Fit the image into the item, keeping its aspect ratio, centred.
    const QSizeF image = texture->textureSize();
    const QRectF bounds = boundingRect();
    const qreal scale = qMin(bounds.width() / image.width(), bounds.height() / image.height());
    const QSizeF shown = image * scale;
    const QRectF rect(bounds.x() + (bounds.width() - shown.width()) / 2,
                      bounds.y() + (bounds.height() - shown.height()) / 2, shown.width(),
                      shown.height());
    if (node->rect() != rect)
        node->setRect(rect);
    return node;
}

void RemoteSurface::mousePressEvent(QMouseEvent *event)
{
    forceActiveFocus(Qt::MouseFocusReason);
    emit clicked();
    event->accept();
}

// While the surface has focus every key belongs to the session: accept them all so nothing
// else in the window reacts (CLAUDE.md, the focused session gets every key). Without the grab,
// Tab and Shift+Tab are left alone so keyboard users can move on.
static bool leavesSurface(const QKeyEvent *event)
{
    return event->key() == Qt::Key_Tab || event->key() == Qt::Key_Backtab;
}

void RemoteSurface::keyPressEvent(QKeyEvent *event)
{
    if (!m_grabKeys && leavesSurface(event)) {
        event->ignore();
        return;
    }
    event->accept();
}

void RemoteSurface::keyReleaseEvent(QKeyEvent *event)
{
    if (!m_grabKeys && leavesSurface(event)) {
        event->ignore();
        return;
    }
    event->accept();
}
