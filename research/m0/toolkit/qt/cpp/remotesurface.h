// The remote-screen surface: a QQuickItem whose scene-graph texture is updated by damage
// rectangles only, read straight from the shared frames (memfd) the producer writes.
#pragma once

#include <QtCore/QObject>
#include <QtCore/QSize>
#include <QtQml/qqmlregistration.h>
#include <QtQuick/QQuickItem>
#include <QtQuick/QSGTexture>

#include <vector>

class QRhi;
class QRhiTexture;
class QRhiReadbackResult;

namespace spike {
struct FrameTake;
}

// Wakes the surface from the producer thread: its signal is emitted from that thread and
// delivered, queued, on the GUI thread. Created once on the GUI thread, lives as long as qApp.
class FrameNotifier : public QObject
{
    Q_OBJECT
public:
    static FrameNotifier *instance();
Q_SIGNALS:
    void frameReady();
};

// A texture the scene graph samples, owned by us. The pending damage is turned into one
// QRhiResourceUpdateBatch::uploadTexture() call (one subresource entry per rectangle) inside
// commitTextureOperations(), which the default texture material calls for every frame it draws
// with this texture, with the renderer's own update batch.
class FrameTexture : public QSGTexture
{
public:
    FrameTexture(QRhi *rhi, QSize size, bool verify);
    ~FrameTexture() override;

    bool isValid() const { return m_texture != nullptr; }
    void addDamage(const spike::FrameTake &take);

    qint64 comparisonKey() const override;
    QRhiTexture *rhiTexture() const override;
    QSize textureSize() const override;
    bool hasAlphaChannel() const override;
    bool hasMipmaps() const override;
    void commitTextureOperations(QRhi *rhi, QRhiResourceUpdateBatch *resourceUpdates) override;

private:
    struct Rect {
        quint32 x, y, w, h;
    };
    QRhiTexture *m_texture = nullptr;
    QSize m_size;
    const uchar *m_base = nullptr;
    quint32 m_stride = 0;
    std::vector<Rect> m_pending;
    bool m_verify = false;
    quint64 m_uploads = 0;
    QRhiReadbackResult *m_readback = nullptr;
};

class RemoteSurface : public QQuickItem
{
    Q_OBJECT
    QML_ELEMENT
    // Set by QML from the core's grab state: while grabbed every key goes to the session,
    // otherwise Tab and Shift+Tab still move the focus on.
    Q_PROPERTY(bool grabKeys MEMBER m_grabKeys NOTIFY grabKeysChanged)

public:
    explicit RemoteSurface(QQuickItem *parent = nullptr);
    ~RemoteSurface() override;

    static void setVerify(bool verify);

Q_SIGNALS:
    void clicked();
    void grabKeysChanged();

protected:
    QSGNode *updatePaintNode(QSGNode *oldNode, UpdatePaintNodeData *data) override;
    void mousePressEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void keyReleaseEvent(QKeyEvent *event) override;

private:
    spike::FrameTake *m_take = nullptr; // render thread only, during sync
    bool m_grabKeys = false;
};
