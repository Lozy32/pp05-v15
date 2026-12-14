using MySqlConnector;
public static class Calculations
{
    public static decimal OrderTotal(MySqlConnection c, int orderId)
    {
        var rows = Database.Rows(c,
            @"SELECT ROUND(COALESCE(SUM(l.quantity*(p.material_cost+p.operation_cost)),0),2) AS total
              FROM orders o
              LEFT JOIN order_lines l ON l.order_id=o.id
              LEFT JOIN v_product_cost p ON p.id=l.product_id
              WHERE o.id=@id", ("@id", orderId));
        return rows.Count == 0 ? 0m : Convert.ToDecimal(rows[0]["total"]);
    }
}