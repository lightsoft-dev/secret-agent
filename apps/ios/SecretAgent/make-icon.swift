import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

// Draws the app icon: the PWA icon (pwa/icon-512.png), an open ring and a dot, at any size.
//   swift make-icon.swift 1024 Sources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png
let size = Int(CommandLine.arguments[1])!
let out = CommandLine.arguments[2]
let s = CGFloat(size) / 1024
let cs = CGColorSpace(name: CGColorSpace.sRGB)!
let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0, space: cs,
                    bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat) -> CGColor { CGColor(colorSpace: cs, components: [r / 255, g / 255, b / 255, 1])! }
ctx.setFillColor(rgb(19, 27, 22))
ctx.fill(CGRect(x: 0, y: 0, width: size, height: size))
// CoreGraphics has y up: the ring runs from 12 o'clock clockwise (on screen) to 15° above 9 o'clock.
ctx.translateBy(x: 0, y: CGFloat(size)); ctx.scaleBy(x: 1, y: -1)
let c = CGPoint(x: 512 * s, y: 512 * s)
ctx.setStrokeColor(rgb(166, 242, 195)); ctx.setLineWidth(72 * s); ctx.setLineCap(.butt)
ctx.addArc(center: c, radius: 312 * s, startAngle: -.pi / 2, endAngle: 195 * .pi / 180, clockwise: false)
ctx.strokePath()
ctx.setFillColor(rgb(166, 242, 195))
ctx.fillEllipse(in: CGRect(x: c.x - 87 * s, y: c.y - 87 * s, width: 174 * s, height: 174 * s))
let dest = CGImageDestinationCreateWithURL(URL(fileURLWithPath: out) as CFURL, UTType.png.identifier as CFString, 1, nil)!
CGImageDestinationAddImage(dest, ctx.makeImage()!, nil)
CGImageDestinationFinalize(dest)
