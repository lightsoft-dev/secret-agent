import Foundation
import ImageIO
import UniformTypeIdentifiers

// Rewrites each PNG without an alpha channel: the App Store refuses an icon that has one.
for path in CommandLine.arguments.dropFirst() {
    let url = URL(fileURLWithPath: path) as CFURL
    let image = CGImageSourceCreateImageAtIndex(CGImageSourceCreateWithURL(url, nil)!, 0, nil)!
    let size = CGRect(x: 0, y: 0, width: image.width, height: image.height)
    let context = CGContext(data: nil, width: image.width, height: image.height, bitsPerComponent: 8, bytesPerRow: 0,
                            space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
    context.draw(image, in: size)
    let out = CGImageDestinationCreateWithURL(url, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(out, context.makeImage()!, nil)
    guard CGImageDestinationFinalize(out) else { fatalError("cannot write \(path)") }
}
