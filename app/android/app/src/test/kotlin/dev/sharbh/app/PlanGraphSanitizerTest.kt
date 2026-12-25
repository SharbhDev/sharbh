package dev.sharbh.app

import dev.sharbh.app.net.PlanGraphResp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PlanGraphSanitizerTest {
    @Test
    fun parseDagBlocksDirectiveTabWhitespaceAndExtraAngleBracketBypasses() {
        val mmd = buildString {
            appendLine("flowchart TD")
            appendLine("%%{init: {'securityLevel': 'loose'}}%%")
            appendLine("click\tA \"javascript:alert(1)\"")
            appendLine("style\tA fill:red")
            appendLine("classDef\tdanger fill:#f00")
            appendLine("linkStyle\t0 stroke:#f00")
            appendLine("A[\"[todo] शरभ Plan\"] --> B[\"[done] OK\"]")
            appendLine("A --> C > evil")
            appendLine("B[\"href = evil\"] --> D[\"ok\"]")
            appendLine("E[\"vbscript:x\"] --> F[\"ok\"]")
        }
        val dag = PlanGraphResp(mermaid = mmd).parseDag()
        assertEquals(2, dag.nodes.size)
        assertEquals("शरभ Plan", dag.nodes.first { it.id == "A" }.label)
        assertFalse(dag.sanitizedMermaid.contains("init:"))
        assertFalse(dag.sanitizedMermaid.contains("click"))
        assertFalse(dag.sanitizedMermaid.contains("style"))
        assertFalse(dag.sanitizedMermaid.contains("classDef"))
        assertFalse(dag.sanitizedMermaid.contains("linkStyle"))
        assertFalse(dag.sanitizedMermaid.contains("evil"))
        assertFalse(dag.sanitizedMermaid.contains("vbscript"))
    }

    @Test
    fun parseDagCapsEdgeCountAndPreservesSurrogateBoundaries() {
        val flood = buildString {
            appendLine("flowchart TD")
            repeat(1_500) { appendLine("A --> B") }
        }
        val dag = PlanGraphResp(mermaid = flood).parseDag()
        assertEquals(PlanGraphResp.MAX_EDGES, dag.edges.size)

        // Ensure truncation at MAX_BYTES does not leave an unpaired high surrogate.
        val emoji = "\uD83D\uDE80"
        val padded = "flowchart TD\nA[\"" + "a".repeat(PlanGraphResp.MAX_BYTES - 17) + emoji + "\"]"
        val truncated = PlanGraphResp(mermaid = padded).parseDag().sanitizedMermaid
        if (truncated.isNotEmpty()) {
            assertTrue(!Character.isHighSurrogate(truncated.last()))
        }
    }
}
