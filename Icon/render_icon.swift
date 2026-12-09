import AppKit
// Original MacCleaner icon: rounded square, teal→indigo gradient, white broom + sparkles.
let S: CGFloat = 1024
let img = NSImage(size: NSSize(width: S, height: S))
img.lockFocus()
let ctx = NSGraphicsContext.current!.cgContext
let inset: CGFloat = 100, side = S - 2*inset
let rect = CGRect(x: inset, y: inset, width: side, height: side)
let shape = NSBezierPath(roundedRect: rect, xRadius: side*0.225, yRadius: side*0.225)
// shadow
ctx.saveGState(); ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: NSColor.black.withAlphaComponent(0.35).cgColor)
NSColor.black.setFill(); shape.fill(); ctx.restoreGState()
// gradient
ctx.saveGState(); shape.addClip()
NSGradient(colors: [NSColor(calibratedRed: 0.20, green: 0.85, blue: 0.80, alpha: 1), NSColor(calibratedRed: 0.27, green: 0.45, blue: 0.98, alpha: 1), NSColor(calibratedRed: 0.45, green: 0.25, blue: 0.85, alpha: 1)])!
  .draw(in: rect, angle: -60)
// soft top highlight
NSGradient(colors: [NSColor.white.withAlphaComponent(0.28), NSColor.white.withAlphaComponent(0)])!
  .draw(in: CGRect(x: inset, y: S/2, width: side, height: side/2), angle: -90)
// broom, rotated
ctx.translateBy(x: S/2 - 30, y: S/2 - 10); ctx.rotate(by: -.pi/5)
let white = NSColor.white
// handle
let handle = NSBezierPath(roundedRect: CGRect(x: -22, y: 40, width: 44, height: 330), xRadius: 22, yRadius: 22)
white.withAlphaComponent(0.95).setFill(); handle.fill()
// collar
let collar = NSBezierPath(roundedRect: CGRect(x: -70, y: 10, width: 140, height: 50), xRadius: 14, yRadius: 14)
NSColor(calibratedRed: 1.0, green: 0.78, blue: 0.30, alpha: 1).setFill(); collar.fill()
// bristles
let b = NSBezierPath(); b.move(to: CGPoint(x: -75, y: 15)); b.line(to: CGPoint(x: 75, y: 15))
b.line(to: CGPoint(x: 150, y: -250)); b.curve(to: CGPoint(x: -150, y: -250), controlPoint1: CGPoint(x: 60, y: -275), controlPoint2: CGPoint(x: -60, y: -275)); b.close()
white.setFill(); b.fill()
NSColor(calibratedRed: 0.30, green: 0.50, blue: 0.95, alpha: 0.35).setStroke()
for i in -3...3 { let l = NSBezierPath(); l.move(to: CGPoint(x: CGFloat(i)*16, y: 0)); l.line(to: CGPoint(x: CGFloat(i)*38, y: -245)); l.lineWidth = 7; l.lineCapStyle = .round; l.stroke() }
ctx.restoreGState()
// sparkles
func sparkle(_ c: CGPoint, _ r: CGFloat, _ a: CGFloat) {
  let p = NSBezierPath(); let k = r*0.22
  p.move(to: CGPoint(x: c.x, y: c.y + r)); p.curve(to: CGPoint(x: c.x + r, y: c.y), controlPoint1: CGPoint(x: c.x + k, y: c.y + k), controlPoint2: CGPoint(x: c.x + k, y: c.y + k))
  p.curve(to: CGPoint(x: c.x, y: c.y - r), controlPoint1: CGPoint(x: c.x + k, y: c.y - k), controlPoint2: CGPoint(x: c.x + k, y: c.y - k))
  p.curve(to: CGPoint(x: c.x - r, y: c.y), controlPoint1: CGPoint(x: c.x - k, y: c.y - k), controlPoint2: CGPoint(x: c.x - k, y: c.y - k))
  p.curve(to: CGPoint(x: c.x, y: c.y + r), controlPoint1: CGPoint(x: c.x - k, y: c.y + k), controlPoint2: CGPoint(x: c.x - k, y: c.y + k))
  NSColor.white.withAlphaComponent(a).setFill(); p.fill()
}
sparkle(CGPoint(x: 700, y: 720), 95, 1); sparkle(CGPoint(x: 790, y: 560), 48, 0.9); sparkle(CGPoint(x: 590, y: 820), 36, 0.8)
img.unlockFocus()
let rep = NSBitmapImageRep(data: img.tiffRepresentation!)!
// force 1024x1024 pixels
let out = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 1024, pixelsHigh: 1024, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState(); NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: out)
rep.draw(in: NSRect(x: 0, y: 0, width: 1024, height: 1024)); NSGraphicsContext.restoreGraphicsState()
try! out.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
