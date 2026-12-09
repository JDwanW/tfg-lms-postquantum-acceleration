----------------------------------------------------------------------------------
-- Company: 
-- Engineer: 
-- 
-- Create Date: 12/09/2026 07:01:20 PM
-- Design Name: 
-- Module Name: keccak_accelerator_test1 - Behavioral
-- Project Name: 
-- Target Devices: 
-- Tool Versions: 
-- Description: 
-- 
-- Dependencies: 
-- 
-- Revision:
-- Revision 0.01 - File Created
-- Additional Comments:
-- 
----------------------------------------------------------------------------------
library IEEE;
use IEEE.STD_LOGIC_1164.ALL;
use IEEE.NUMERIC_STD.ALL;
use STD.TEXTIO.ALL;
use IEEE.STD_LOGIC_TEXTIO.ALL;

entity keccak_accelerator_sim is
end keccak_accelerator_sim;

architecture sim of keccak_accelerator_sim is

    signal clk          : std_logic := '0';
    signal rst          : std_logic := '1';
    signal input_ready  : std_logic;
    signal input_valid  : std_logic := '0';
    signal input        : std_logic_vector(25*64 - 1 downto 0) := (others => '0');
    signal output_ready : std_logic := '0';
    signal output_valid : std_logic;
    signal output       : std_logic_vector(25*64 - 1 downto 0);

    constant CLK_PERIOD : time := 10 ns;

begin

    uut: entity work.keccak_accelerator
        port map (
            clk          => clk,
            rst          => rst,
            input_ready  => input_ready,
            input_valid  => input_valid,
            input        => input,
            output_ready => output_ready,
            output_valid => output_valid,
            output       => output
        );

    clk_process : process
    begin
        clk <= '0';
        wait for CLK_PERIOD / 2;
        clk <= '1';
        wait for CLK_PERIOD / 2;
    end process;

    stim_proc : process
        file f_in          : text open read_mode is "data.txt";
        variable line_buf  : line;
        variable v_word    : std_logic_vector(63 downto 0);
        variable vector_id : integer := 0;
        variable errors    : integer := 0;
    begin
        rst          <= '1';
        input_valid  <= '0';
        output_ready <= '0';
        wait for CLK_PERIOD * 5;
        rst <= '0';
        wait for CLK_PERIOD * 2;

        while not endfile(f_in) loop
            vector_id := vector_id + 1;

            -- 1. Saltar cabecera "In" y empaquetar las 25 palabras en el bus de 1600 bits
            readline(f_in, line_buf);
            for i in 0 to 24 loop
                readline(f_in, line_buf);
                hread(line_buf, v_word);
                input((i + 1)*64 - 1 downto i*64) <= v_word;
            end loop;

            -- 2. Handshake de entrada (esperar input_ready='1' y activar input_valid='1' 1 ciclo)
            if input_ready /= '1' then
                wait until input_ready = '1';
            end if;
            wait until rising_edge(clk);
            input_valid <= '1';
            wait until rising_edge(clk);
            input_valid <= '0';

            -- 3. Esperar a que output_valid='1' (24 ciclos después)
            wait until output_valid = '1';

            -- 4. Saltar cabecera "Out" y verificar las 25 palabras en paralelo
            readline(f_in, line_buf);
            for i in 0 to 24 loop
                readline(f_in, line_buf);
                hread(line_buf, v_word);

                if output((i + 1)*64 - 1 downto i*64) /= v_word then
                    report "ERROR en Vector " & integer'image(vector_id) &
                           " | Palabra " & integer'image(i) &
                           " | Esperado: " & to_hstring(v_word) &
                           " | Obtenido: " & to_hstring(output((i + 1)*64 - 1 downto i*64))
                    severity error;
                    errors := errors + 1;
                end if;
            end loop;

            -- 5. Confirmar recepción con output_ready='1' durante 1 ciclo
            wait until rising_edge(clk);
            output_ready <= '1';
            wait until rising_edge(clk);
            output_ready <= '0';
            wait until rising_edge(clk);
        end loop;

        file_close(f_in);

        if errors = 0 then
            report "EXITO TOTAL: Se verificaron " & integer'image(vector_id) &
                   " bloques de keccak_accelerator (1600-bit valid/ready) sin errores." severity note;
        else
            report "FALLO: Se encontraron " & integer'image(errors) &
                   " errores en " & integer'image(vector_id) & " bloques." severity failure;
        end if;

        std.env.stop;
        wait;
    end process;

end sim;
