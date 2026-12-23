package li.vda.pqpn

import org.junit.Assert.assertEquals
import org.junit.Test

class Ipv4ExitRoutesTest {
    @Test
    fun exitChoiceOnlyChangesIpv4DefaultRoute() {
        val routes = listOf("0.0.0.0/0", "10.0.0.0/8", "::/0", "2001:db8::/32", "::ffff:0.0.0.0/0")
        assertEquals(routes, ipv4ExitRoutes(routes, Ipv4ExitMode.GATEWAY))
        assertEquals(routes, ipv4ExitRoutes(routes, Ipv4ExitMode.ON))
        assertEquals(routes.drop(1), ipv4ExitRoutes(routes, Ipv4ExitMode.OFF))
        assertEquals(routes.drop(1) + "0.0.0.0/0", ipv4ExitRoutes(routes.drop(1), Ipv4ExitMode.ON))
        assertEquals(routes.drop(1), ipv4ExitRoutes(routes.drop(1), Ipv4ExitMode.OFF))
    }
}
