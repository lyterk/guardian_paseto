defmodule Guardian.Token.PasetoTest do
  use ExUnit.Case
  use ExUnitProperties

  defmodule TestingModule do
    use Guardian,
      otp_app: :testing_module,
      token_module: Guardian.Token.Paseto

    def subject_for_token(resource, _claims) do
      {:ok, resource.id}
    end

    def resource_from_claims(claims) do
      {:ok, claims}
    end
  end

  alias Guardian.Token.Paseto, as: GuardianPaseto

  defp claims_generator(_x \\ :string)

  defp claims_generator(:atom) do
    ExUnitProperties.gen all(
                           key <- StreamData.atom(:alphanumeric),
                           value <- StreamData.atom(:alphanumeric)
                         ) do
      %{key => value}
    end
  end

  defp claims_generator(:string) do
    ExUnitProperties.gen all(
                           key <- StreamData.string(:ascii, min_length: 1),
                           value <- StreamData.string(:ascii, min_length: 1)
                         ) do
      %{key => value}
    end
  end

  defp secret_key_generator(version, purpose) do
    key_len = 32

    ExUnitProperties.gen all(
                           key <-
                             StreamData.string(:ascii, min_length: key_len, max_length: key_len)
                         ) do
      case purpose do
        "local" ->
          key

        "public" ->
          case version do
            # :crypto.hmac was deprecated as of Erlang/OTP 24, so v1 is no longer used.
            "v2" ->
              {:ok, pk, sk} = Salty.Sign.Ed25519.keypair()
              {pk, sk}
          end
      end
    end
  end

  defp version_generator() do
    ExUnitProperties.gen all(key <- StreamData.member_of(["v2"])) do
      key
    end
  end

  defp purpose_generator() do
    ExUnitProperties.gen all(key <- StreamData.member_of(["local", "public"])) do
      key
    end
  end

  defp version_chooser(version, purpose),
    do: [version, purpose] |> Enum.join("_") |> String.to_atom()

  defp token_generator(claims, version, purpose, secret_key) do
    chosen_version = version_chooser(version, purpose)
    kwargs = [secret_key: secret_key, allowed_algos: chosen_version]

    ExUnitProperties.gen all(_x <- StreamData.integer()) do
      GuardianPaseto.create_token(%{}, claims, kwargs)
    end
  end

  property "Property tests for build_claims/5" do
    check all(
            claims <- claims_generator(:atom),
            {:ok, built_claims} = GuardianPaseto.build_claims(%{}, %{}, %{}, claims)
          ) do
      assert Enum.all?(Enum.map(Map.keys(built_claims), &is_binary/1))
    end
  end

  property "Property tests for create_token/3" do
    check all(
            claims <- claims_generator(),
            version <- version_generator(),
            purpose <- purpose_generator(),
            secret_key <- secret_key_generator(version, purpose),
            {:ok, token} <- token_generator(claims, version, purpose, secret_key)
          ) do
      assert is_binary(token)
      {:ok, %Paseto.Token{payload: payload}} = Paseto.parse_token(token, secret_key)
      assert payload == claims |> Poison.encode!()

      {:ok, decoded_token} =
        GuardianPaseto.refresh(%{}, token,
          secret_key: secret_key,
          allowed_algos: version_chooser(version, purpose)
        )

      assert {:ok, claims |> Poison.encode!()} ==
               GuardianPaseto.refresh(%{}, token,
                 secret_key: secret_key,
                 allowed_algos: version_chooser(version, purpose)
               )

      case purpose do
        "public" ->
          assert claims == GuardianPaseto.peek(%{}, token)

        "local" ->
          assert {:error, :no_peek_for_encrypted_tokens} == GuardianPaseto.peek(%{}, token)
      end
    end
  end

  property "Property tests for revoke/3" do
    check all(
            claims <- claims_generator(),
            version <- version_generator(),
            purpose <- purpose_generator(),
            secret_key <- secret_key_generator(version, purpose),
            {:ok, token} <- token_generator(claims, version, purpose, secret_key)
          ) do
      {:ok, {_old_token, old_claims}, {_new_token, new_claims}} =
        GuardianPaseto.refresh(%{}, token,
          secret_key: secret_key,
          allowed_algos: version_chooser(version, purpose)
        )

      assert old_claims == new_claims
      assert new_claims == claims |> Poison.encode!()
    end
  end

  property "Property tests for revoke/4" do
    check all(
            claims <- claims_generator(),
            revokation_response = GuardianPaseto.revoke(%{}, claims, "token", []),
            max_runs: 50
          ) do
      assert revokation_response == {:ok, claims}
    end
  end

  property "Property tests for token_id/0" do
    check all(
            _ <- StreamData.integer(),
            token_id = GuardianPaseto.token_id(),
            max_runs: 50
          ) do
      {retatom, _retval} = UUID.info(token_id)
      assert retatom == :ok
    end
  end
end
