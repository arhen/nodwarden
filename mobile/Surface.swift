import SwiftUI

struct Surface<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 16) { content }
                .padding(18).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
