"""Bước 7. Chỉ diễn giải tập con Python cho hàm giảm giá, không exec mã từ AI."""
import ast
import math
import operator as op
from src.contracts import QAResult, ValidationResult
from src.qa.discount_oracle import CASES, discount_percent

OPS = {ast.Add: op.add, ast.Sub: op.sub, ast.Mult: op.mul, ast.FloorDiv: op.floordiv,
       ast.Div: op.truediv, ast.Mod: op.mod, ast.Lt: op.lt, ast.LtE: op.le,
       ast.Gt: op.gt, ast.GtE: op.ge, ast.Eq: op.eq, ast.NotEq: op.ne,
       ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}


class Unsupported(Exception):
    pass


class NegativeOrder(Exception):
    pass


def _number(x):
    if type(x) not in (float, int) or not abs(x) <= 10**20:
        raise Unsupported
    return x


def _expr(node, env):
    def read(n):
        return _expr(n, env)
    match node:
        case ast.Constant(value=v) if type(v) in (int, float, str, bool):
            return v
        case ast.Name(id=name):
            return env[name]
        case ast.List(elts=items) | ast.Tuple(elts=items) | ast.Set(elts=items):
            if not all(isinstance(i, ast.Constant) for i in items):
                raise Unsupported
            return tuple(map(read, items))
        case ast.UnaryOp(op=ast.USub(), operand=x):
            return -_number(read(x))
        case ast.UnaryOp(op=ast.Not(), operand=x):
            return not read(x)
        case ast.Dict(keys=keys, values=values) if all(isinstance(k, ast.Constant) for k in keys):
            return {k.value: read(v) for k, v in zip(keys, values)}
        case ast.Call(func=ast.Attribute(value=ast.Name(id="math"), attr="floor"),
                      args=[x], keywords=[]) if "math" not in env:
            return math.floor(_number(read(x)))
        case ast.Call(func=ast.Name(id="floor"), args=[x], keywords=[]) if "floor" not in env:
            return math.floor(_number(read(x)))
        case ast.Call(func=ast.Name(id="isinstance"), args=[x, kinds], keywords=[]):
            names = kinds.elts if isinstance(kinds, ast.Tuple) else [kinds]
            allowed = {"int": int, "float": float, "str": str}
            if not all(isinstance(n, ast.Name) and n.id in allowed for n in names):
                raise Unsupported
            return isinstance(read(x), tuple(allowed[n.id] for n in names))
        case ast.BinOp(left=a, op=operation, right=b):
            return _number(OPS[type(operation)](_number(read(a)), _number(read(b))))
        case ast.Compare(left=a, ops=ops, comparators=items):
            left = read(a)
            for operation, item in zip(ops, items):
                right = read(item)
                if not OPS[type(operation)](left, right):
                    return False
                left = right
            return True
        case ast.BoolOp(op=operation, values=items):
            for item in items:
                value = read(item)
                if bool(value) == isinstance(operation, ast.Or):
                    return value
            return value
        case ast.IfExp(test=t, body=a, orelse=b):
            return read(a if read(t) else b)
        case ast.Call(func=ast.Name(id=f), args=args, keywords=[]) if f in ("min","max","int") and f not in env:
            values = [_number(read(x)) for x in args]
            if f == "int" and len(values) == 1:
                return int(values[0])
            if f != "int" and len(values) >= 2:
                return (min if f == "min" else max)(values)
    raise Unsupported


def _run(body, env):
    for stmt in body:
        match stmt:
            case ast.Return(value=value):
                return _expr(value, env)
            case ast.If(test=t, body=a, orelse=b):
                result = _run(a if _expr(t, env) else b, env)
                if result is not None:
                    return result
            case ast.Assign(targets=[ast.Name(id=k)], value=value):
                env[k] = _expr(value, env)
            case ast.AnnAssign(target=ast.Name(id=k), value=value) if value is not None:
                env[k] = _expr(value, env)
            case ast.AugAssign(target=ast.Name(id=k) as target, op=operation, value=v):
                env[k] = _expr(ast.BinOp(target, operation, v), env)
            case ast.Raise(exc=ast.Call(func=ast.Name(id="ValueError"), args=args,
                                        keywords=[]), cause=None) if "ValueError" not in env:
                for arg in args:
                    _expr(arg, env)
                raise NegativeOrder
            case ast.Expr(value=ast.Constant(value=str())):
                continue
            case _:
                raise Unsupported


def evaluate_code(code: str) -> QAResult:
    total = len(CASES)
    if not isinstance(code, str) or not code.strip() or len(code) > 12000:
        return QAResult(False, False, 0, total, "Reject", notes="Đầu vào sai, chưa chạy logic")
    try:
        tree = ast.parse(code)
        compile(tree, "<candidate>", "exec")  # Chỉ kiểm tra cú pháp.
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return QAResult(False, False, 0, total, "Fix", notes="Sai cú pháp, chưa chạy logic")
    # Cho phép: import math, hằng số cấp module, docstring và đúng một hàm.
    constants, functions = {}, []
    try:
        for node in tree.body:
            match node:
                case ast.FunctionDef():
                    functions.append(node)
                case ast.Import(names=[ast.alias(name="math", asname=None)]):
                    pass
                case ast.ImportFrom(module="math", names=[ast.alias(name="floor", asname=None)], level=0):
                    pass
                case ast.Assign() | ast.AnnAssign() | ast.Expr(value=ast.Constant()):
                    _run([node], constants)
                case _:
                    raise Unsupported
    except (Unsupported, ArithmeticError, TypeError, KeyError, ValueError, RecursionError):
        return QAResult(True, False, 0, total, "Reject", notes="Ngoài phạm vi kiểm thử")
    if len(functions) != 1:
        return QAResult(True, False, 0, total, "Reject", notes="Cần đúng một hàm")
    fn = functions[0]
    args = fn.args
    if (len(args.args) != 2 or args.vararg or args.kwarg or args.posonlyargs
            or args.kwonlyargs or args.defaults or fn.decorator_list
            or any(isinstance(n, (ast.Import, ast.ImportFrom, ast.While,
                                  ast.For, ast.Lambda, ast.Yield, ast.YieldFrom))
                   for n in ast.walk(fn))):
        return QAResult(True, False, 0, total, "Reject", notes="Ngoài phạm vi kiểm thử")
    failed = []
    for i, (amount, day, expected) in enumerate(CASES, 1):
        try:
            env = {**constants, **dict(zip([a.arg for a in args.args], (amount, day)))}
            actual = _run(fn.body, env)
            if isinstance(actual, dict):  # Định dạng theo đề S01
                discount = actual.get("discount_amount")
                rate = actual.get("discount_rate")
                ok = (expected is not None
                      and type(rate) in (int, float) and 0 <= rate <= 0.18
                      and math.isclose(rate, discount_percent(amount, day) / 100,
                                       rel_tol=0, abs_tol=1e-12)
                      and actual.get("final_amount") == amount - expected)
            else:
                discount, ok = actual, True
            ok = ok and type(discount) is int and discount == expected
        except NegativeOrder:
            ok = expected is None
        except (Unsupported, RecursionError):
            return QAResult(True, False, i-1-len(failed), total, "Reject", failed,
                            "Dừng vì cú pháp Python chưa được hỗ trợ")
        except (ArithmeticError, TypeError, KeyError, ValueError):
            ok = False
        if not ok:
            failed.append(f"TC{i:02}")
    return QAResult(True, not failed, total-len(failed), total,
                    "Fix" if failed else "Accept", failed, "Kiểm thử hàm giảm giá")


def evaluate_response(result: ValidationResult) -> QAResult:
    """Gọi sau khi kết thúc vòng retry. Không dùng nhãn AI làm kết luận."""
    if not result.valid or not result.parsed_data:
        return QAResult(False, False, 0, 0, "Reject", notes="JSON lỗi, chưa kiểm tra mã")
    return evaluate_code(result.parsed_data.get("code"))


def qa_gate(parsed_data: dict, task_type: str) -> QAResult:
    """Hàm để pipeline gọi: qa_fn(parsed_data, task_type)."""
    return evaluate_code(parsed_data.get("code"))
