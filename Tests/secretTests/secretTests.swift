import XCTest
@testable import secret

final class MappingTests: XCTestCase {
    func testProfiles() throws {
        let config = "[dev]\nKEY = \"app/dev\" # comment\n[stage]\nKEY=\"app/stage\""
        XCTAssertEqual(try mappings(["dev"]) { config }, ["KEY":"app/dev"])
        XCTAssertThrowsError(try mappings(["prod"]) { config })
    }
    func testExplicit() throws {
        XCTAssertEqual(try mappings(["--env","KEY=a/b","--env","ID=user"]) { "" },
                       ["KEY":"a/b","ID":"user"])
    }
    func testInvalid() {
        for args in [["--env","KEY=../test"],["--env","1=x"],["--env","KEY=x","--env","KEY=y"],["--env","KEY=x","--env"]] {
            XCTAssertThrowsError(try mappings(args) { "" })
        }
    }
}
