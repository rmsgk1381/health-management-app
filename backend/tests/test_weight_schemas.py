from decimal import Decimal

import pytest
from pydantic import ValidationError

from main import WeightRecordCreate, WeightRecordResponse

# 체중 문자열을 정확한 Decimal 값으로 변환하는지 확인한다.
def test_weight_request_parses_decimal_string() -> None:
    payload = WeightRecordCreate.model_validate({"weight_kg": "70.50"})

    assert payload.weight_kg == Decimal("70.50")

@pytest.mark.parametrize("weight", ["70.555", "70.500"])
# 소수 자릿수가 2자리를 넘는 체중 문자열을 거부하는지 확인한다.
def test_weight_request_rejects_more_than_two_decimal_places(
    weight: str,
) -> None:
    with pytest.raises(ValidationError):
        WeightRecordCreate.model_validate({"weight_kg": weight})

@pytest.mark.parametrize("weight", ["0.09", "500.01"])
# 허용 범위를 벗어난 체중 문자열을 거부하는지 확인한다.
def test_weight_request_rejects_values_outside_range(weight: str) -> None:
    with pytest.raises(ValidationError):
        WeightRecordCreate.model_validate({"weight_kg": weight})

@pytest.mark.parametrize("weight", [70.5, "1e2", "70,5"])
# 문자열이 아니거나 허용된 십진수 표기가 아닌 값을 거부하는지 확인한다.
def test_weight_request_rejects_invalid_decimal_formats(weight: object) -> None:
    with pytest.raises(ValidationError):
        WeightRecordCreate.model_validate({"weight_kg": weight})

# 응답 체중을 문자열로, 생성 시각을 오프셋과 함께 직렬화하는지 확인한다.
def test_weight_response_serializes_decimal_and_timezone_offset() -> None:
    response = WeightRecordResponse.model_validate({
        "id": "00000000-0000-4000-8000-000000000001",
        "weight_kg": "70.50",
        "created_at": "2026-11-30T09:00:00+09:00",
        "note": None,
    })
    data = response.model_dump(mode="json")

    assert data["weight_kg"] == "70.50"
    assert data["created_at"].endswith("+09:00")

# 생성 시각 필드가 응답 스키마에만 있는지 확인한다.
def test_created_at_is_response_only() -> None:
    assert "created_at" in WeightRecordResponse.model_fields
    assert "created_at" not in WeightRecordCreate.model_fields

@pytest.mark.parametrize("weight", ["0.10", "500.00"])
# 허용 범위의 양 끝 체중값을 받아들이는지 확인한다.
def test_weight_request_accepts_range_boundaries(weight: str) -> None:
    payload = WeightRecordCreate.model_validate({"weight_kg": weight})

    assert payload.weight_kg == Decimal(weight)
