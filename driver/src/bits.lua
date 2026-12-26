-- Operadores de bits do Lua 5.3 (hub). Isolados aqui para os testes em LuaJIT os trocarem.
return {
  bxor = function(a, b) return a ~ b end,
  band = function(a, b) return a & b end,
  rshift = function(a, n) return a >> n end,
}
